#!/usr/bin/env python3
"""Falco file source -> OCSF 2004 -> OpenSearch sink, using local servers only."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


class State:
    documents = []
    lock = threading.Lock()


class Sink(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        doc = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with State.lock:
            State.documents.append(doc)
        self.send_response(201)
        self.end_headers()

    def log_message(self, *_):
        pass


def wait_for(predicate, timeout=10):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if predicate():
            return
        time.sleep(0.03)
    raise AssertionError("collector did not deliver the Falco finding")


def delivered(marker):
    with State.lock:
        return any(marker in json.dumps(doc) for doc in State.documents)


def main():
    root = Path(__file__).resolve().parents[1]
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="falco-runtime-") as directory, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sink) as sink:
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        sbom = Path(directory) / "sbom.yaml"
        sbom.write_text("scan_interval: 0\n")
        falco = Path(directory) / "falco.json"
        falco.touch()
        env = dict(
            os.environ,
            TRACE_MODE="off",
            POLICY_ENABLED="false",
            SINKS_ALERTFLEX_INCIDENT_ENABLED="false",
            ALTPROBE_GATEWAY_TYPE="apisix",
            ALTPROBE_LOG_DEBUG="false",
            ALTPROBE_MODSEC_RULESET="",
            ALTPROBE_PROBE_NAME="review-falco",
            ALTPROBE_METRICS_INTERVAL="0",
            ALTPROBE_SBOM_CONFIG=str(sbom),
            ALTPROBE_INT_GUARD=str(root / "etc" / "int_guard.yaml"),
            SINKS_ALERTFLEX_URL="",
            SINKS_ALERTFLEX_KEY="",
            SINKS_OPENSEARCH_URL=f"http://127.0.0.1:{sink.server_port}",
            SINKS_OPENSEARCH_USER="test",
            SINKS_OPENSEARCH_PWD="test",
            SINKS_OPENSEARCH_TYPES="OCSF",
            SINKS_SPLUNK_URL="",
            SINKS_GRAYLOG_URL="",
            SINKS_TRACE_SPOOL_DIR=directory + "/traces",
            SOURCES_REDIS_HOST="",
            SOURCES_PROXY_LOG="",
            SOURCES_SURICATA_LOG="",
            SOURCES_OPENSHELL_LOG="",
            SOURCES_FALCO_LOG=str(falco),
            SOURCES_FALCO_CONSUMER_ID="42",
            SOURCES_FALCO_CONSUMER_NAME="agent-a",
            CORRELATOR_DETECTION_ENABLED="false",
        )
        with (Path(directory) / "collector.log").open("wb") as log:
            proc = subprocess.Popen([str(binary), "docker"], env=env, stdout=log, stderr=log)
            try:
                time.sleep(0.4)
                assert proc.poll() is None, "collector failed to start"
                record = {
                    "uuid": "runtime-falco-1",
                    "output": "12:00:00: Critical MCP Shell Execution bash -c curl",
                    "priority": "Critical",
                    "rule": "MCP Shell Execution",
                    "time": "2026-12-10T12:00:00.123456789Z",
                    "source": "syscall",
                    "tags": ["alertflex"],
                    "output_fields": {
                        "container.id": "c1",
                        "container.name": "agent",
                        "proc.name": "bash",
                        "proc.pid": 4242,
                        "proc.cmdline": "bash -c curl",
                        "fd.name": "/etc/passwd",
                    },
                }
                falco.write_text(json.dumps(record) + "\n")
                wait_for(lambda: delivered("runtime-falco-1"))
                with State.lock:
                    doc = next(d for d in State.documents if d.get("class_uid") == 2004)
                assert doc["type_uid"] == 200401
                assert doc["finding_info"]["title"] == "MCP Shell Execution"
                assert doc["severity_id"] == 5 and doc["severity"] == "Critical"
                assert doc["agent"] == {"id": "42", "name": "agent-a"}
                assert doc["unmapped"]["source_event_type"] == "falco"
                assert doc["unmapped"]["falco"]["uuid"] == "runtime-falco-1"
                assert doc["unmapped"]["falco"]["signal"] == "SIG_TOOL_ABUSE"
                assert doc["process"]["name"] == "bash" and doc["process"]["pid"] == 4242
                assert doc["container"]["uid"] == "c1"
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
                assert proc.returncode == 0, "collector must stop cleanly"


if __name__ == "__main__":
    main()
