#!/usr/bin/env python3
"""Verify Claude Code + Prempti + Falco inside an OpenShell microVM."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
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

AGENT = LAB / "agent"
DEFAULT_IMAGE = "altprobe-openshell-claude:lab"
DEFAULT_BASE_IMAGE = "python:3.12-slim"
AGENT_NAME = "openshell-vm-claude"
CONSUMER_ID = "42"
GATEWAY = os.environ.get("OPENSHELL_GATEWAY") or os.environ.get("OPENSHELL_GATEWAY_NAME") or "altprobe-openshell-lab"


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(evidence, url, run_id, host_kernel, guest_kernel, timeout=30):
    versions = json.loads((evidence / "versions.json").read_text(encoding="utf-8"))
    for name in ("claude", "prempti", "falco"):
        if not isinstance(versions.get(name), str) or not versions[name]:
            raise RuntimeError(f"versions.json has no {name} version")
    if versions.get("guest", {}).get("release") != guest_kernel:
        raise RuntimeError("the sandbox kernel changed while the workload ran")
    if not guest_kernel or guest_kernel == host_kernel:
        raise RuntimeError("the workload did not run on a distinct guest kernel")

    mock = json.loads((evidence / "mock.json").read_text(encoding="utf-8"))
    if "read_result_confirmed" not in mock.get("steps", []):
        raise RuntimeError("the mock did not receive the real result of the Read tool")
    claude = json.loads((evidence / "claude.json").read_text(encoding="utf-8"))
    session = claude.get("session_id")
    if not session or claude.get("is_error"):
        raise RuntimeError("Claude Code did not return a successful session")
    expected = f"PREMPTI_LAB_READ_{run_id}"
    if expected not in claude.get("result", ""):
        raise RuntimeError("Claude Code did not return the fixture text")
    if "claude-interceptor" not in (evidence / "claude-settings.json").read_text(encoding="utf-8"):
        raise RuntimeError("Prempti did not register the Claude Code hook")

    path = f"/sandbox/workspace/lab-prempti-{run_id}.txt"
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
    index = f"ocsf-1.8.0-2004-*-openshell-claude-{run_id}-*"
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
                    and doc.get("agent") == {"id": CONSUMER_ID, "name": AGENT_NAME}
                    and original.get("source") == "coding_agent"
                    and finding.get("title") == "Coding Agent Event Seen"
                    and any(fields == falco_comparable_fields(event["output_fields"])
                            and doc.get("message") == finding.get("desc") == event["message"]
                            for event in records)):
                (evidence / "opensearch-finding.json").write_text(
                    json.dumps(hit, indent=2) + "\n", encoding="utf-8")
                return {"claude_session_id": session, "path": path,
                        "hook": fields.get("agent.hook_event_name"), "correlation_id": fields.get("correlation.id"),
                        "index": hit["_index"], "document_id": hit["_id"], "finding_uid": finding.get("uid"),
                        "versions": versions}
        time.sleep(0.5)
    raise RuntimeError("OpenSearch has no matching Falco OCSF finding with the original Falco message and fields")


def wait_opensearch(port, timeout=90):
    opener = build_opener(ProxyHandler({}))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with opener.open(f"http://127.0.0.1:{port}/_cluster/health?wait_for_status=yellow&timeout=2s",
                             timeout=4) as response:
                if json.load(response).get("status") in {"yellow", "green"}:
                    time.sleep(1)
                    return
        except (HTTPError, URLError, TimeoutError, OSError):
            pass
        time.sleep(0.5)
    raise RuntimeError("OpenSearch did not become ready before the workload")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-host", default="unix:///var/run/docker.sock")
    parser.add_argument("--run-id", default=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid4().hex[:6])
    parser.add_argument("--no-build", action="store_true", help="Use existing VM and Altprobe images")
    parser.add_argument("--rebuild", action="store_true", help="Rebuild the Claude Code VM image")
    parser.add_argument("--keep-sandbox", action="store_true", help="Keep the microVM sandbox after verification")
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
    claude_sha256 = receipt.read_text(encoding="ascii").strip()
    if sha256(archive) != PREMPTI_SHA256 or sha256(claude) != claude_sha256:
        parser.error("Cached binaries failed verification. Run prepare.py")

    run_dir = REPO / ".local" / "openshell-claude" / "runs" / args.run_id
    run_dir.mkdir(parents=True)
    evidence = run_dir / "evidence"
    evidence.mkdir()
    (evidence / "falco.log").touch()
    download_dir = run_dir / "download"
    download_dir.mkdir()
    env = {**os.environ, "LAB_RUN_ID": args.run_id, "LAB_RUN_DIR": str(run_dir),
           "LAB_OS_PORT": "", "LAB_TRANSPORT_PORT": ""}
    http_port, transport_port = ports()
    env.update(LAB_OS_PORT=str(http_port), LAB_TRANSPORT_PORT=str(transport_port))
    env["PATH"] = str(Path.home() / ".local" / "bin") + os.pathsep + env.get("PATH", "")
    for name in ("DOCKER_CONTEXT", "DOCKER_HOST"):
        env.pop(name, None)
    docker = ["docker", "--host", args.docker_host]
    compose = [*docker, "compose", "-p", f"af-openshell-claude-{args.run_id}", "-f", LAB / "compose.yaml"]
    image = env.get("OPENSHELL_CLAUDE_IMAGE", DEFAULT_IMAGE)
    base_image = env.get("LAB_CLAUDE_BASE_IMAGE", DEFAULT_BASE_IMAGE)
    gateway_script = LAB.parent / "lab_openshell" / "openshell" / "run_gateway.sh"
    openshell = shutil.which("openshell", path=env["PATH"]) or str(Path.home() / ".local" / "bin" / "openshell")

    def gateway_env():
        result = {**env, "OPENSHELL_GATEWAY": GATEWAY, "OPENSHELL_GATEWAY_NAME": GATEWAY}
        return result

    def command(argv, *, timeout=180, check=True, capture=True, env_override=None):
        return subprocess.run([str(x) for x in argv], cwd=LAB, env=env_override or env,
                              text=True, encoding="utf-8", errors="replace", timeout=timeout,
                              check=check, capture_output=capture)

    def run_docker(*arguments):
        return command([*docker, *arguments]).stdout.strip()

    def ensure_gateway():
        try:
            status = command([openshell, "--gateway", GATEWAY, "status"], check=False, timeout=15)
        except subprocess.TimeoutExpired:
            status = None
        if status is not None and status.returncode == 0:
            return
        if not gateway_script.is_file():
            raise RuntimeError("OpenShell gateway is not running and the lab gateway starter is missing")
        started = command(["bash", gateway_script], check=False, timeout=300, env_override=gateway_env())
        (run_dir / "gateway.log").write_text(started.stdout + started.stderr, encoding="utf-8")
        started.check_returncode()
        try:
            ready = command([openshell, "--gateway", GATEWAY, "status"], check=False, timeout=15)
        except subprocess.TimeoutExpired:
            ready = None
        if ready is None or ready.returncode != 0:
            raise RuntimeError("OpenShell VM gateway did not become ready")

    def stage_and_build_vm():
        context = LAB / ".local" / "vm-image"
        context.mkdir(parents=True, exist_ok=True)
        stamp_path = LAB / ".local" / "vm-image.sha256"
        base_id = ""
        try:
            base_id = run_docker("image", "inspect", "--format", "{{.Id}}", base_image)
        except (subprocess.SubprocessError, OSError):
            pass
        stamp_input = "\n".join((
            base_image, base_id, claude_sha256, PREMPTI_SHA256,
            file_sha256(AGENT / "Dockerfile"), file_sha256(AGENT / "run_workload.py"),
            file_sha256(AGENT / "mock_anthropic.py"),
        )).encode()
        stamp = hashlib.sha256(stamp_input).hexdigest()
        existing = ""
        try:
            existing = run_docker("image", "inspect", "--format", "{{.Id}}", image)
        except (subprocess.SubprocessError, OSError):
            pass
        if existing and not args.rebuild and stamp_path.is_file() and stamp_path.read_text(encoding="ascii").strip() == stamp:
            return existing
        if args.no_build:
            if not existing:
                raise RuntimeError(f"VM image {image} is missing; rerun without --no-build")
            return existing

        for source, name in (
            (claude, "claude"),
            (archive, "prempti.tar.gz"),
            (AGENT / "run_workload.py", "run_workload.py"),
            (AGENT / "mock_anthropic.py", "mock_anthropic.py"),
            (AGENT / "Dockerfile", "Dockerfile"),
        ):
            target = context / name
            if target.exists():
                try:
                    if os.path.samefile(source, target):
                        continue
                except OSError:
                    pass
            target.unlink(missing_ok=True)
            try:
                os.link(source, target)
            except OSError:
                shutil.copy2(source, target)
        built = command([*docker, "build", "-t", image, "-f", context / "Dockerfile", context],
                        timeout=600, capture=True)
        (run_dir / "vm-image-build.log").write_text(built.stdout + built.stderr, encoding="utf-8")
        stamp_path.write_text(stamp + "\n", encoding="ascii")
        return run_docker("image", "inspect", "--format", "{{.Id}}", image)

    report = {"run_id": args.run_id, "started_at": datetime.now(timezone.utc).isoformat(),
              "status": "RUNNING", "docker_host": args.docker_host,
              "claude_sha256": claude_sha256, "prempti_sha256": PREMPTI_SHA256,
              "gateway": GATEWAY, "image": image, "agent_name": AGENT_NAME,
              "consumer_id": CONSUMER_ID, "host_kernel": os.uname().release}
    sandbox = ""
    compose_started = False
    try:
        report["checkout"] = source_receipt(REPO)
        report["lab_sources"] = {str(path.relative_to(LAB)): file_sha256(path) for path in (
            LAB / "compose.yaml", LAB / "prepare.py", LAB / "run.py",
            AGENT / "Dockerfile", AGENT / "run_workload.py", AGENT / "mock_anthropic.py",
        )}
        docker_os = command(docker + ["info", "--format", "{{.OperatingSystem}}"]).stdout.strip()
        if "docker desktop" in docker_os.lower():
            raise RuntimeError("Select native Docker in the Linux host")
        report["docker_os"] = docker_os
        report["compose_version"] = command(docker + ["compose", "version", "--short"]).stdout.strip()

        package_sha256 = release_package_digest(expected=env.get("ALTPROBE_PACKAGE_SHA256", ""))
        env["ALTPROBE_PACKAGE_SHA256"] = package_sha256
        image_id = stage_and_build_vm()
        report["image_id"] = image_id
        ensure_gateway()

        compose_started = True
        up = command([*compose, "up", "-d", "--wait", "--wait-timeout", "180",
                      *( [] if args.no_build else ["--build"]), "opensearch", "altprobe"],
                     check=False, timeout=420)
        (run_dir / "compose-up.log").write_text(up.stdout + up.stderr, encoding="utf-8")
        up.check_returncode()
        probe_container = command([*compose, "ps", "-q", "altprobe"]).stdout.strip()
        report["altprobe_release"] = verify_running_release(probe_container, package_sha256, run_docker=run_docker)
        wait_opensearch(http_port)

        name = "cl-" + uuid4().hex[:8]
        created = command([openshell, "--gateway", GATEWAY, "sandbox", "create", "--name", name,
                           "--from", image, "--detach", "--env", f"LAB_RUN_ID={args.run_id}",
                           "--", "python", "-c", "import time; time.sleep(900)"], timeout=300)
        (run_dir / "sandbox-create.log").write_text(created.stdout + created.stderr, encoding="utf-8")
        sandbox = name
        sandbox_json = command([openshell, "--gateway", GATEWAY, "sandbox", "get", name, "--output", "json"])
        sandbox_data = json.loads(sandbox_json.stdout)
        report["sandbox_name"] = name
        report["sandbox_uid"] = sandbox_data["id"]
        report["sandbox_phase"] = sandbox_data.get("phase")
        guest_kernel = command([openshell, "--gateway", GATEWAY, "sandbox", "exec", "-n", name,
                                "--no-login-shell", "--", "uname", "-r"], timeout=60).stdout.strip().splitlines()[-1]
        report["guest_kernel"] = guest_kernel
        if guest_kernel == report["host_kernel"]:
            raise RuntimeError("the sandbox kernel matches the host; expected an OpenShell microVM")

        workload = command([openshell, "--gateway", GATEWAY, "sandbox", "exec", "-n", name,
                            "--no-login-shell", "--", "python", "/usr/local/bin/run_workload.py"], timeout=180)
        (run_dir / "workload.log").write_text(workload.stdout + workload.stderr, encoding="utf-8")

        downloaded = command([openshell, "--gateway", GATEWAY, "sandbox", "download", name,
                              "/sandbox/evidence", str(download_dir)], timeout=180)
        (run_dir / "download.log").write_text(downloaded.stdout + downloaded.stderr, encoding="utf-8")
        if not (download_dir / "falco.log").is_file():
            raise RuntimeError("the sandbox did not return a Falco log")
        for source in sorted(download_dir.rglob("*")):
            if not source.is_file():
                continue
            relative = source.relative_to(download_dir)
            target = evidence / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if relative.as_posix() == "falco.log":
                # The Falco file source tails from its current offset. Append the
                # finalized VM evidence into the already-mounted empty file.
                with target.open("ab") as output, source.open("rb") as input_file:
                    shutil.copyfileobj(input_file, output)
            else:
                shutil.copy2(source, target)
        report["sandbox_phase_after_workload"] = json.loads(
            command([openshell, "--gateway", GATEWAY, "sandbox", "get", name, "--output", "json"]).stdout
        ).get("phase")
        report["opensearch_url"] = f"http://127.0.0.1:{http_port}"
        report["finding"] = verify(evidence, report["opensearch_url"], args.run_id,
                                   report["host_kernel"], report["guest_kernel"])
        report["status"] = "PASS"
        report["checks"] = [
            "distinct guest kernel",
            "Claude Code, Prempti and Falco version evidence",
            "Prempti Claude Code hook",
            "mock-confirmed Read tool result",
            "Falco coding_agent Read alert from the Claude session",
            "Altprobe Falco source to OCSF 2004",
            "Altprobe binary release verified",
        ]
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, AssertionError) as error:
        report.update(status="FAIL", error=str(error))
        if isinstance(error, subprocess.CalledProcessError):
            report["stderr"] = (error.stderr or "")[-4000:]
            report["stdout"] = (error.stdout or "")[-4000:]
    finally:
        if sandbox and not args.keep_sandbox:
            try:
                deleted = command([openshell, "--gateway", GATEWAY, "sandbox", "delete", sandbox], check=False, timeout=60)
                (run_dir / "sandbox-delete.log").write_text(deleted.stdout + deleted.stderr, encoding="utf-8")
            except (OSError, subprocess.SubprocessError) as error:
                report.setdefault("cleanup_errors", []).append(str(error))
        if compose_started:
            try:
                logs = command([*compose, "logs", "--no-color"], check=False, timeout=30)
                (run_dir / "compose.log").write_text(logs.stdout + logs.stderr, encoding="utf-8")
                stopped = command([*compose, "stop"], check=False, timeout=60)
                (run_dir / "compose-stop.log").write_text(stopped.stdout + stopped.stderr, encoding="utf-8")
            except (OSError, subprocess.SubprocessError) as error:
                report.setdefault("cleanup_errors", []).append(str(error))
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        (run_dir / "run.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"{report['status']} {run_dir / 'run.json'}", flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
