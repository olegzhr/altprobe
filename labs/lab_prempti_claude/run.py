#!/usr/bin/env python3
"""Verify real Claude Code → Prempti → Falco JSONL → Altprobe → OpenSearch."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, ProxyHandler
from uuid import uuid4

from prepare import CACHE, PREMPTI, PREMPTI_SHA256

LAB = Path(__file__).resolve().parent
REPO = LAB.parents[1]
sys.path.insert(0, str(LAB.parent / "common"))
sys.path.insert(0, str(LAB.parent))
from lab_support import falco_comparable_fields, release_package_digest, verify_running_release
from native_oci import ports, sha256, source_receipt


def verify(evidence, url, run_id, timeout=30):
    mock = json.loads((evidence / "mock.json").read_text(encoding="utf-8"))
    if "read_result_confirmed" not in mock["steps"]:
        raise RuntimeError("The mock did not receive the real result of the Read tool")
    claude = json.loads((evidence / "claude.json").read_text(encoding="utf-8"))
    session = claude.get("session_id")
    if not session:
        raise RuntimeError("Claude Code did not report a session ID")
    path = f"/workspace/lab-prempti-{run_id}.txt"
    records = []
    for line in (evidence / "falco.log").read_text(encoding="utf-8").splitlines():
        # Falco appends human-readable counters when the supervisor stops it.
        if not line.lstrip().startswith("{"):
            continue
        event = json.loads(line)
        fields = event.get("output_fields", {})
        if (event.get("source") == "coding_agent" and event.get("rule") == "Coding Agent Event Seen"
                and isinstance(event.get("message"), str) and event["message"]
                and fields.get("agent.name") == "claude_code" and fields.get("agent.session_id") == session
                and fields.get("tool.name") == "Read" and fields.get("tool.file_path") == path
                and fields.get("tool.use_id") == "toolu_prempti_lab_read" and fields.get("correlation.id")):
            records.append(event)
    if not records:
        raise RuntimeError("Falco has no Read alert with message text for this Claude session and fixture")

    opener = build_opener(ProxyHandler({}))
    index = f"ocsf-1.8.0-2004-*-prempti-{run_id}-*"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with opener.open(f"{url}/{index}/_search?size=64", timeout=4) as response:
                hits = json.load(response)["hits"]["hits"]
        except HTTPError as error:
            if error.code != 404:
                raise
            hits = []
        except (URLError, TimeoutError):
            hits = []
        for hit in hits:
            doc = hit["_source"]
            original = doc.get("unmapped", {}).get("falco", {})
            fields = original.get("output_fields")
            finding = doc.get("finding_info", {})
            if (doc.get("class_uid") == 2004 and doc.get("type_uid") == 200401
                    and doc.get("metadata", {}).get("log_name") == "falco_alertflex"
                    and doc.get("agent") == {"id": "42", "name": "prempti-claude"}
                    and original.get("source") == "coding_agent"
                    and finding.get("title") == "Coding Agent Event Seen"
                    and any(fields == falco_comparable_fields(event["output_fields"])
                            and doc.get("message") == finding.get("desc") == event["message"]
                            for event in records)):
                (evidence / "opensearch-finding.json").write_text(
                    json.dumps(hit, indent=2) + "\n", encoding="utf-8")
                return {"claude_session_id": session, "path": path, "hook": fields["agent.hook_event_name"],
                        "correlation_id": fields["correlation.id"], "index": hit["_index"],
                        "document_id": hit["_id"], "finding_uid": finding["uid"]}
        time.sleep(0.5)
    raise RuntimeError("OpenSearch has no matching OCSF finding with the original Falco message and fields")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-host", default="unix:///var/run/docker.sock")
    parser.add_argument("--no-build", action="store_true", help="Use an existing verified release image")
    parser.add_argument("--run-id", default=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid4().hex[:6])
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or not args.docker_host.startswith("unix:///"):
        parser.error("Use a Linux host or Ubuntu WSL with its native Docker Unix socket")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,35}", args.run_id):
        parser.error("Use a lowercase run ID up to 36 characters")
    claude = CACHE / "claude"
    receipt = CACHE / "claude.sha256"
    archive = CACHE / PREMPTI
    if not all(path.is_file() for path in (claude, receipt, archive)):
        parser.error("Run prepare.py to cache the pinned Claude Code and Prempti binaries first")
    if sha256(archive) != PREMPTI_SHA256 or sha256(claude) != receipt.read_text(encoding="ascii").strip():
        parser.error("Cached binaries failed verification. Run prepare.py")

    run_dir = REPO / ".local" / "lab-prempti" / "runs" / args.run_id
    run_dir.mkdir(parents=True)
    evidence = run_dir / "evidence"
    evidence.mkdir()
    (evidence / "falco.log").touch()
    workspace = run_dir / "workspace"
    workspace.mkdir()
    (workspace / f"lab-prempti-{args.run_id}.txt").write_text(
        f"PREMPTI_LAB_READ_{args.run_id}\n", encoding="ascii")
    http_port, transport_port = ports()
    env = {**os.environ, "LAB_RUN_ID": args.run_id, "LAB_RUN_DIR": str(run_dir),
           "LAB_OS_PORT": str(http_port), "LAB_TRANSPORT_PORT": str(transport_port),
           "LAB_PREMPTI_ARCHIVE": str(archive),
           "LAB_CLAUDE_BINARY": str(claude), "LAB_UID": str(os.getuid()), "LAB_GID": str(os.getgid())}
    for name in ("DOCKER_CONTEXT", "DOCKER_HOST"):
        env.pop(name, None)
    docker = ["docker", "--host", args.docker_host]
    compose = [*docker, "compose", "-p", f"af-prempti-{args.run_id}", "-f", LAB / "compose.yaml"]

    def command(argv, *, timeout=60, check=True):
        return subprocess.run([str(x) for x in argv], cwd=LAB, env=env, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=check, capture_output=True)

    def run_docker(*arguments):
        return command([*docker, *arguments]).stdout.strip()

    report = {"run_id": args.run_id, "started_at": datetime.now(timezone.utc).isoformat(),
              "status": "RUNNING", "docker_host": args.docker_host,
              "claude_sha256": receipt.read_text(encoding="ascii").strip(), "prempti_sha256": PREMPTI_SHA256}
    workload = ""
    started = False
    try:
        report["checkout"] = source_receipt(REPO)
        report["lab_sources"] = {name: sha256(LAB / name) for name in (
            "compose.yaml", "prepare.py", "run.py", "workload/run_workload.py", "workload/mock_anthropic.py",
        )}
        docker_os = command([*docker, "info", "--format", "{{.OperatingSystem}}"]).stdout.strip()
        if "docker desktop" in docker_os.lower():
            raise RuntimeError("Select native Docker in the Linux host")
        report["docker_os"] = docker_os
        report["compose_version"] = command([*docker, "compose", "version", "--short"]).stdout.strip()
        package_sha256 = release_package_digest(expected=env.get("ALTPROBE_PACKAGE_SHA256", ""))
        env["ALTPROBE_PACKAGE_SHA256"] = package_sha256
        command([*compose, "config", "--quiet"])
        started = True
        build_flag = "--no-build" if args.no_build else "--build"
        up = command([*compose, "up", "-d", build_flag, "--wait", "--wait-timeout", "130", "opensearch", "altprobe"],
                     check=False, timeout=420)
        (run_dir / "compose-up.log").write_text(up.stdout + up.stderr, encoding="utf-8")
        up.check_returncode()
        probe_container = command([*compose, "ps", "-q", "altprobe"]).stdout.strip()
        report["altprobe_release"] = verify_running_release(probe_container, package_sha256, run_docker=run_docker)

        created = command([*compose, "run", "-d", "--no-deps", "claude"], timeout=70)
        (run_dir / "workload-start.log").write_text(created.stderr, encoding="utf-8")
        workload = created.stdout.strip().splitlines()[-1]
        if not re.fullmatch(r"[0-9a-f]{12,64}", workload):
            raise RuntimeError("Compose did not return a Claude container ID")
        image, network = command([*docker, "inspect", "--format",
                                  "{{.Image}} {{.HostConfig.NetworkMode}}", workload]).stdout.split()
        status = command([*docker, "wait", workload], timeout=110).stdout.strip()
        report["workload"] = {"container": workload, "image_id": image, "network": network, "exit": status}
        if status != "0" or network != "none":
            raise RuntimeError(f"Claude workload failed or used an unexpected network: {report['workload']}")

        report["versions"] = json.loads((evidence / "versions.json").read_text(encoding="utf-8"))
        report["opensearch_url"] = f"http://127.0.0.1:{http_port}"
        report["finding"] = verify(evidence, report["opensearch_url"], args.run_id)
        if verify_running_release(probe_container, package_sha256, run_docker=run_docker) != report["altprobe_release"]:
            raise RuntimeError("Altprobe binary changed during the run")
        report["status"] = "PASS"
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, AssertionError) as error:
        report.update(status="FAIL", error=str(error))
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            report["stderr"] = error.stderr[-4000:]
    finally:
        if started:
            for name, argv in (
                ("workload", [*docker, "logs", workload] if workload else []),
                ("compose", [*compose, "logs", "--no-color"]),
                ("cleanup", [*compose, "stop"]),
            ):
                if argv:
                    try:
                        result = command(argv, check=False, timeout=25)
                        (run_dir / f"{name}.log").write_text(result.stdout + result.stderr, encoding="utf-8")
                    except (OSError, subprocess.SubprocessError) as error:
                        report.setdefault("cleanup_errors", []).append(str(error))
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        (run_dir / "run.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"{report['status']} {run_dir / 'run.json'}", flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
