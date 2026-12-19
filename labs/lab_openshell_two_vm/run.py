#!/usr/bin/env python3
"""Two OpenShell microVMs with native supervisor identity and OCSF."""
import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, ProxyHandler
from uuid import uuid4

LAB = Path(__file__).resolve().parent
REPO = LAB.parents[1]
sys.path.insert(0, str(LAB.parent / "common"))
sys.path.insert(0, str(LAB.parent))
from lab_support import release_package_digest, verify_running_release
from native_oci import sha256, source_receipt

CONSUMERS = {"a": "44", "b": "45"}
GATEWAY = os.environ.get("OPENSHELL_GATEWAY") or os.environ.get("OPENSHELL_GATEWAY_NAME") or "altprobe-openshell-lab"
VM_IMAGE = "python:3.12-slim"
ALLOWED_PATHS = {"/vm-a", "/vm-b"}


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def free_ports(count):
    sockets = []
    try:
        for _ in range(count):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def resolve_host_ip():
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            for item in socket.getaddrinfo("host.docker.internal", None, family, socket.SOCK_STREAM):
                address = item[4][0]
                if ":" not in address:
                    return address
        except OSError:
            continue
    raise RuntimeError("host.docker.internal does not resolve on the gateway host")


def wait_tcp(host, port, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError(f"TCP endpoint {host}:{port} did not become ready")


def wait_for(predicate, description, timeout, interval=1.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            result = predicate()
        except (OSError, ValueError, KeyError, URLError, TimeoutError) as error:
            last = error
            result = None
        else:
            last = None
        if result:
            return result
        time.sleep(interval)
    raise RuntimeError(f"timed out waiting for {description}; last={last!r}")


def json_lines(path):
    path = Path(path)
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.lstrip().startswith("{"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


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
    raise RuntimeError("OpenSearch did not become ready")


def search(url, index, size=500):
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(f"{url}/{index}/_search?size={size}", timeout=10) as response:
            return [hit["_source"] for hit in json.load(response).get("hits", {}).get("hits", [])]
    except HTTPError as error:
        if error.code == 404:
            return []
        raise


class TargetHandler(BaseHTTPRequestHandler):
    log_path = None
    run_id = None
    lock = threading.Lock()

    def do_GET(self):
        if self.path not in ALLOWED_PATHS:
            self.send_error(404)
            return
        body = json.dumps({"ok": True, "run_id": self.run_id, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        record = {
            "time": time.time(),
            "run_id": self.run_id,
            "path": self.path,
            "host": self.headers.get("Host"),
            "client_ip": self.client_address[0],
        }
        with self.lock, Path(self.log_path).open("a", encoding="utf-8") as output:
            output.write(json.dumps(record, separators=(",", ":")) + "\n")

    def log_message(self, format, *args):
        pass


def supervisor_records(state_dir, sandbox_uid):
    path = state_dir / "sandboxes" / sandbox_uid / "supervisor.err.log"
    if not path.is_file():
        return []
    records = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        marker = "OCSF-JSON "
        if marker not in line:
            continue
        try:
            records.append(json.loads(line.split(marker, 1)[1]))
        except json.JSONDecodeError:
            continue
    return records


def verify_supervisor(state_dir, sandbox_uid, port):
    def find():
        records = supervisor_records(state_dir, sandbox_uid)
        allowed = [event for event in records
                   if event.get("class_uid") == 4001 and event.get("action_id") == 1
                   and ((event.get("device") or {}).get("container") or {}).get("uid") == sandbox_uid
                   and (event.get("firewall_rule") or {}).get("name") == "native_target"
                   and int((event.get("dst_endpoint") or {}).get("port") or 0) == port]
        denied = [event for event in records
                  if event.get("class_uid") == 4001 and event.get("action_id") == 2
                  and ((event.get("device") or {}).get("container") or {}).get("uid") == sandbox_uid]
        http = [event for event in records
                if event.get("class_uid") == 4002
                and ((event.get("device") or {}).get("container") or {}).get("uid") == sandbox_uid]
        if allowed and denied and http:
            return allowed, denied, http
        return None

    return wait_for(find, f"native OpenShell supervisor events for {sandbox_uid}", 60, 1.0)


def verify_ocsf(url, run_id, sandbox_uid, consumer, path):
    def find():
        base = f"http://127.0.0.1:{url}" if isinstance(url, int) else url
        allowed = [doc for doc in search(base, f"ocsf-1.8.0-4001-*-openshell-two-vm-{run_id}-*")
                   if doc.get("class_uid") == 4001 and doc.get("action_id") == 1
                   and str((doc.get("agent") or {}).get("id")) == consumer
                   and ((doc.get("device") or {}).get("container") or {}).get("uid") == sandbox_uid
                   and (doc.get("firewall_rule") or {}).get("name") == "native_target"]
        denied = [doc for doc in search(base, f"ocsf-1.8.0-4001-*-openshell-two-vm-{run_id}-*")
                  if doc.get("class_uid") == 4001 and doc.get("action_id") == 2
                  and str((doc.get("agent") or {}).get("id")) == consumer
                  and ((doc.get("device") or {}).get("container") or {}).get("uid") == sandbox_uid]
        http = [doc for doc in search(base, f"ocsf-1.8.0-4002-*-openshell-two-vm-{run_id}-*")
                if doc.get("class_uid") == 4002
                and str((doc.get("agent") or {}).get("id")) == consumer
                and ((doc.get("device") or {}).get("container") or {}).get("uid") == sandbox_uid
                and path in str((doc.get("http_request") or {}).get("url", ""))]
        if allowed and denied and http:
            return {"allowed": allowed[-1], "denied": denied[-1], "http": http[-1]}
        return None

    return wait_for(find, f"OCSF native 4001/4002 for consumer {consumer}", 120, 1.0)


def verify_target_log(path, run_id):
    requests = json_lines(path)
    found = {}
    for endpoint in ("/vm-a", "/vm-b"):
        match = [item for item in requests
                 if item.get("path") == endpoint and item.get("run_id") == run_id]
        if not match:
            raise RuntimeError(f"target log has no {endpoint} request")
        found[endpoint] = match[-1]
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-host", default="unix:///var/run/docker.sock")
    parser.add_argument("--run-id", default=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid4().hex[:6])
    parser.add_argument("--no-build", action="store_true", help="Use existing support images")
    parser.add_argument("--keep-sandboxes", action="store_true", help="Keep both microVM sandboxes")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or not args.docker_host.startswith("unix:///"):
        parser.error("Use a Linux host or Ubuntu WSL with its native Docker Unix socket")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,35}", args.run_id):
        parser.error("Use a lowercase run ID up to 36 characters")

    run_dir = REPO / ".local" / "openshell-two-vm" / "runs" / args.run_id
    run_dir.mkdir(parents=True)
    spool_dir = run_dir / "openshell"
    spool_dir.mkdir()
    spool = spool_dir / "ocsf.jsonl"
    spool.write_text("", encoding="utf-8")
    target_dir = run_dir / "target"
    target_dir.mkdir()
    target_log = target_dir / "requests.jsonl"
    target_log.write_text("", encoding="utf-8")
    identity_file = run_dir / "shipper-identity.json"
    identity_file.write_text('{"sandboxes": {}}\n', encoding="utf-8")

    host_ip = resolve_host_ip()
    os_port, = free_ports(1)
    env = {**os.environ, "LAB_RUN_ID": args.run_id, "LAB_RUN_DIR": str(run_dir),
           "LAB_OS_PORT": str(os_port)}
    env["PATH"] = str(Path.home() / ".local" / "bin") + os.pathsep + env.get("PATH", "")
    for name in ("DOCKER_CONTEXT", "DOCKER_HOST"):
        env.pop(name, None)
    docker = ["docker", "--host", args.docker_host]
    compose = [*docker, "compose", "-p", f"af-openshell-two-vm-{args.run_id}", "-f", LAB / "compose.yaml"]
    openshell = shutil.which("openshell", path=env["PATH"]) or str(Path.home() / ".local" / "bin" / "openshell")
    gateway_script = LAB.parent / "lab_openshell" / "openshell" / "run_gateway.sh"
    state_dir = Path(env.get("OPENSHELL_VM_STATE_DIR", Path.home() / ".local" / "state" / "alertflex-openshell-lab" / "vm"))

    def gateway_env():
        return {**env, "OPENSHELL_GATEWAY": GATEWAY, "OPENSHELL_GATEWAY_NAME": GATEWAY}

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

    sandboxes = {}
    composes_started = False
    target_server = None
    target_thread = None
    report = {"run_id": args.run_id, "started_at": datetime.now(timezone.utc).isoformat(),
              "status": "RUNNING", "docker_host": args.docker_host, "gateway": GATEWAY,
              "host_kernel": os.uname().release, "host_ip": host_ip, "vm_image": VM_IMAGE,
              "consumers": CONSUMERS, "target": "host HTTP target, direct through supervisor"}
    try:
        report["checkout"] = source_receipt(REPO)
        report["lab_sources"] = {str(path.relative_to(LAB)): file_sha256(path) for path in (
            LAB / "compose.yaml", LAB / "run.py", LAB / "shipper/config.json",
        )}
        docker_os = command(docker + ["info", "--format", "{{.OperatingSystem}}"]).stdout.strip()
        if "docker desktop" in docker_os.lower():
            raise RuntimeError("Select native Docker in the Linux host")
        report["docker_os"] = docker_os
        report["compose_version"] = command(docker + ["compose", "version", "--short"]).stdout.strip()
        package_sha256 = release_package_digest(expected=env.get("ALTPROBE_PACKAGE_SHA256", ""))
        env["ALTPROBE_PACKAGE_SHA256"] = package_sha256
        ensure_gateway()

        # Only the support services are Docker containers.  The two sandboxes
        # below are OpenShell microVMs; the target is a plain host HTTP server.
        composes_started = True
        up = command([*compose, "up", "-d", "--wait", "--wait-timeout", "240", "redis", "opensearch"],
                     check=False, timeout=600)
        (run_dir / "compose-up.log").write_text(up.stdout + up.stderr, encoding="utf-8")
        up.check_returncode()
        wait_opensearch(os_port)

        TargetHandler.log_path = str(target_log)
        TargetHandler.run_id = args.run_id
        target_server = ThreadingHTTPServer(("0.0.0.0", 0), TargetHandler)
        target_port = target_server.server_address[1]
        target_thread = threading.Thread(target=target_server.serve_forever, daemon=True)
        target_thread.start()
        report["target_port"] = target_port
        report["target_url_base"] = f"http://host.docker.internal:{target_port}"
        wait_tcp(host_ip, target_port, 15)

        since = int(time.time())
        report["since"] = since
        for label in ("a", "b"):
            name = "vm" + label + "-" + uuid4().hex[:6]
            created = command([openshell, "--gateway", GATEWAY, "sandbox", "create", "--name", name,
                               "--from", VM_IMAGE, "--detach", "--",
                               "python", "-c", "import time; time.sleep(900)"], timeout=300)
            (run_dir / f"sandbox-{label}-create.log").write_text(created.stdout + created.stderr, encoding="utf-8")
            sandboxes[label] = name
            data = json.loads(command([openshell, "--gateway", GATEWAY, "sandbox", "get", name,
                                       "--output", "json"]).stdout)
            report[f"sandbox_{label}_name"] = name
            report[f"sandbox_{label}_uid"] = data["id"]
            report[f"sandbox_{label}_phase"] = data.get("phase")
            guest_kernel = command([openshell, "--gateway", GATEWAY, "sandbox", "exec", "-n", name,
                                    "--no-login-shell", "--", "uname", "-r"], timeout=60).stdout.strip().splitlines()[-1]
            report[f"guest_kernel_{label}"] = guest_kernel
            if guest_kernel == report["host_kernel"]:
                raise RuntimeError(f"sandbox {label} kernel matches the host; expected an OpenShell microVM")
            policy = command([openshell, "--gateway", GATEWAY, "policy", "update", name,
                              "--rule-name", "native_target",
                              "--binary", "/usr/local/bin/python3.12",
                              "--add-endpoint",
                              f"host.docker.internal:{target_port}:read-only:rest:enforce:allowed-ip={host_ip}/32",
                              "--wait"], timeout=120)
            (run_dir / f"sandbox-{label}-policy.log").write_text(policy.stdout + policy.stderr, encoding="utf-8")

            allowed = command([openshell, "--gateway", GATEWAY, "sandbox", "exec", "-n", name,
                               "--no-login-shell", "--env", f"TARGET_URL={report['target_url_base']}/vm-{label}",
                               "--", "python", "-c",
                               "import os,urllib.request; response=urllib.request.urlopen(os.environ['TARGET_URL'], timeout=20); print(response.status); print(response.read().decode())"],
                              timeout=90)
            (run_dir / f"workload-{label}-allowed.log").write_text(allowed.stdout + allowed.stderr, encoding="utf-8")
            denied = command([openshell, "--gateway", GATEWAY, "sandbox", "exec", "-n", name,
                              "--no-login-shell", "--env", "DENIED_URL=https://blocked.example/",
                              "--", "python", "-c",
                              "import os,urllib.request\ntry:\n urllib.request.urlopen(os.environ['DENIED_URL'], timeout=10)\n print('unexpected-success')\nexcept Exception as error:\n print(type(error).__name__)"],
                             timeout=90)
            (run_dir / f"workload-{label}-denied.log").write_text(denied.stdout + denied.stderr, encoding="utf-8")

        collected = command(["bash", LAB.parent / "lab_openshell" / "openshell" / "collect.sh",
                             str(since), str(spool), *(report[f"sandbox_{label}_uid"] for label in ("a", "b"))],
                            timeout=90)
        (run_dir / "collect.log").write_text(collected.stdout + collected.stderr, encoding="utf-8")

        sandbox_map = {report[f"sandbox_{label}_uid"]: CONSUMERS[label] for label in ("a", "b")}
        identity_file.write_text(json.dumps({"sandboxes": {report[f"sandbox_{k}_uid"]: {"consumer_id": str(CONSUMERS[k]), "sandbox_name": report[f"sandbox_{k}_name"]} for k in ("a", "b")}}, indent=2) + "\n", encoding="utf-8")
        report["identity_map"] = {
            "sandboxes": sandbox_map,
            "vms": [{"label": label, "sandbox_uid": report[f"sandbox_{label}_uid"],
                     "sandbox_name": report[f"sandbox_{label}_name"], "consumer_id": CONSUMERS[label]}
                    for label in ("a", "b")],
        }
        (run_dir / "identity-map.json").write_text(json.dumps(report["identity_map"], indent=2) + "\n", encoding="utf-8")

        altprobe_up = command([*compose, "up", "-d", "--wait", "--wait-timeout", "240",
                               *( [] if args.no_build else ["--build"]), "shipper", "altprobe"],
                              check=False, timeout=600)
        (run_dir / "compose-altprobe.log").write_text(altprobe_up.stdout + altprobe_up.stderr, encoding="utf-8")
        altprobe_up.check_returncode()
        probe_container = command([*compose, "ps", "-q", "altprobe"]).stdout.strip()
        report["altprobe_release"] = verify_running_release(probe_container, package_sha256, run_docker=run_docker)

        report["target_requests"] = verify_target_log(target_log, args.run_id)
        report["supervisor"] = {}
        report["ocsf"] = {}
        for label in ("a", "b"):
            uid = report[f"sandbox_{label}_uid"]
            allowed, denied, http = verify_supervisor(state_dir, uid, target_port)
            report["supervisor"][label] = {"allowed": allowed[-1], "denied": denied[-1], "http": http[-1]}
            (run_dir / f"openshell-{label}.jsonl").write_text(
                "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in (*allowed, *denied, *http)),
                encoding="utf-8")
            report["ocsf"][label] = verify_ocsf(f"http://127.0.0.1:{os_port}", args.run_id, uid,
                                                CONSUMERS[label], f"/vm-{label}")

        report["status"] = "PASS"
        report["checks"] = [
            "two distinct OpenShell microVM sandbox IDs",
            "distinct guest kernel on both microVMs",
            "each sandbox has a native OpenShell allowed and denied 4001 decision",
            "each sandbox has a native OpenShell 4002 HTTP event",
            "OpenShell supervisor identifies the sandbox UUID without Suricata or an egress proxy",
            "shipper identity_map maps sandbox UUID to Consumer 44 and 45",
            "OCSF 4001 allowed/denied and 4002 HTTP for Consumers 44 and 45",
            "target received both direct requests through the OpenShell supervisor",
        ]
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, AssertionError) as error:
        report.update(status="FAIL", error=str(error))
        if isinstance(error, subprocess.CalledProcessError):
            report["stderr"] = (error.stderr or "")[-4000:]
            report["stdout"] = (error.stdout or "")[-4000:]
    finally:
        for label, name in sandboxes.items():
            if not args.keep_sandboxes:
                try:
                    deleted = command([openshell, "--gateway", GATEWAY, "sandbox", "delete", name],
                                      check=False, timeout=60)
                    (run_dir / f"sandbox-{label}-delete.log").write_text(
                        deleted.stdout + deleted.stderr, encoding="utf-8")
                except (OSError, subprocess.SubprocessError) as error:
                    report.setdefault("cleanup_errors", []).append(str(error))
        if target_server is not None:
            try:
                target_server.shutdown()
                target_server.server_close()
            except OSError as error:
                report.setdefault("cleanup_errors", []).append(str(error))
        if composes_started:
            try:
                logs = command([*compose, "logs", "--no-color"], check=False, timeout=30)
                (run_dir / "compose.log").write_text(logs.stdout + logs.stderr, encoding="utf-8")
                down = command([*compose, "down"], check=False, timeout=90)
                (run_dir / "compose-down.log").write_text(down.stdout + down.stderr, encoding="utf-8")
            except (OSError, subprocess.SubprocessError) as error:
                report.setdefault("cleanup_errors", []).append(str(error))
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        (run_dir / "run.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"{report['status']} {run_dir / 'run.json'}", flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
