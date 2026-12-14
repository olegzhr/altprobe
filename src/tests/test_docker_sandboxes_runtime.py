#!/usr/bin/env python3
"""Verify finalized audit files, Redis delivery, and OCSF routing."""
from contextlib import contextmanager
import http.server
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading

from test_falco_runtime import wait_for


class Sink(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        record = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.documents[record["metadata"]["uid"]] = (self.path, record)
        self.server.count += 1
        self.send_response(201)
        self.end_headers()

    def log_message(self, *_):
        pass


class Redis(socketserver.StreamRequestHandler):
    def handle(self):
        while raw := self.rfile.readline():
            arguments = []
            for _ in range(int(raw[1:])):
                size = int(self.rfile.readline()[1:])
                arguments.append(self.rfile.read(size))
                assert self.rfile.read(2) == b"\r\n"
            assert arguments == [b"LPOP", b"log_docker_sandboxes"]
            if self.server.records:
                record = self.server.records.pop(0)
                self.wfile.write(b"$" + str(len(record)).encode() + b"\r\n" + record + b"\r\n")
            else:
                self.wfile.write(b"$-1\r\n")


def event(uid, action, **payload):
    return dict(audit_event_id=uid, timestamp="2026-12-10T12:00:00.123456789Z",
                schema_version="1.228.0", action_type=action, sandbox_id="test-sandbox",
                audit_session_id="test-session", user_email="demo@example.invalid", **payload)


@contextmanager
def collector(binary, env, root):
    log_path = root / "collector.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen([binary, "docker"], env=env, stdout=log, stderr=log)
        try:
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            assert process.returncode == 0, log_path.read_text(errors="replace")


def main():
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="docker-sandboxes-runtime-") as directory, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sink) as sink, \
            socketserver.ThreadingTCPServer(("127.0.0.1", 0), Redis) as redis:
        root = Path(directory)
        source_root = Path(__file__).resolve().parents[1]
        sbom = root / "sbom.yaml"
        sbom.write_text("scan_interval: 0\n")
        audit = root / "audit"
        audit.mkdir()
        state = root / "audit.done"
        sink.count = 0
        sink.documents = {}
        redis.records = []
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        threading.Thread(target=redis.serve_forever, daemon=True).start()
        env = dict(os.environ, TRACE_MODE="off", POLICY_ENABLED="false",
                   SINKS_ALERTFLEX_INCIDENT_ENABLED="false", ALTPROBE_GATEWAY_TYPE="apisix",
                   ALTPROBE_METRICS_INTERVAL="0", ALTPROBE_SBOM_CONFIG=str(sbom),
                   ALTPROBE_INT_GUARD=str(source_root / "etc/int_guard.yaml"),
                   SINKS_ALERTFLEX_URL="", SINKS_OPENSEARCH_URL=f"http://127.0.0.1:{sink.server_port}",
                   SINKS_OPENSEARCH_USER="test", SINKS_OPENSEARCH_PWD="test",
                   SINKS_OPENSEARCH_TYPES="OCSF,HTTP", SINKS_SPLUNK_URL="", SINKS_GRAYLOG_URL="",
                   SINKS_TRACE_SPOOL_DIR=str(root / "traces"), SOURCES_REDIS_HOST="",
                   SOURCES_PROXY_LOG="", SOURCES_SURICATA_LOG="", SOURCES_FALCO_LOG="",
                   SOURCES_OPENSHELL_LOG="", CORRELATOR_DETECTION_ENABLED="false",
                   SOURCES_DOCKER_SANDBOXES_DIR=str(audit), SOURCES_DOCKER_SANDBOXES_STATE=str(state))
        network = event("net", "network_egress", network_egress={"destination_port": "443"},
                        decision="AUDIT_DECISION_DENY", enforcement_mode="audit",
                        resource_id="example.invalid:443")
        http_event = event("http", "http_request",
                           http_request={"method": "HTTP_METHOD_POST", "host": "2001:db8::1",
                                         "port": "8080", "path": "/v1/items?discard=secret"},
                           decision="AUDIT_DECISION_DENY", enforcement_mode="enforce",
                           deny_reason=["denied: rule matched op(action=net:connect:tcp)"])
        unfinished = audit / "audit-01.tmp"
        unfinished.write_text(json.dumps(network) + "\n")
        (audit / "audit-02.jsonl").write_text(json.dumps(http_event) + "\n")
        with collector(binary, env, root):
            wait_for(lambda: "audit-02.jsonl" in state.read_text() if state.exists() else False)
            assert "net" not in sink.documents
            unfinished.rename(audit / "audit-01.jsonl")
            wait_for(lambda: "audit-01.jsonl" in state.read_text())
            wait_for(lambda: "net" in sink.documents and "http" in sink.documents)
            net_index, net = sink.documents["net"]
            http_index, received = sink.documents["http"]
            assert "-4001-network_activity" in net_index
            assert "-4002-http_activity" in http_index
            assert net["status_id"] == 0 and net["severity_id"] == 1
            assert "policy_blocked" not in net["unmapped"]["docker_sandboxes"]
            assert received["status_id"] == 2 and received["activity_id"] == 6
            assert received["unmapped"]["docker_sandboxes"]["deny_reason"].startswith("denied:")
            assert received["dst_endpoint"] == {"ip": "2001:db8::1", "port": 8080}
            assert received["http_request"]["url"] == "/v1/items"
            assert "demo@example.invalid" not in json.dumps(sink.documents)

        with collector(binary, env, root):
            (audit / "audit-03.jsonl").write_text(json.dumps(event("life", "session")))
            wait_for(lambda: "audit-03.jsonl" in state.read_text())
            assert sink.count == 3 and sink.documents["life"][1]["class_uid"] == 6002

        cases = {"tool_execution": 6003, "policy_sync": 5019,
                 "pii_detection": 2004, "filesystem_mount": 0}
        redis.records = [json.dumps(event(action, action)).encode() for action in cases]
        env.update(SOURCES_DOCKER_SANDBOXES_DIR="", SOURCES_DOCKER_SANDBOXES_REDIS="log_docker_sandboxes",
                   SOURCES_REDIS_HOST="127.0.0.1", SOURCES_REDIS_PORT=str(redis.server_address[1]))
        with collector(binary, env, root):
            wait_for(lambda: all(action in sink.documents for action in cases))
            assert all(sink.documents[action][1]["class_uid"] == cls for action, cls in cases.items())


if __name__ == "__main__":
    main()
