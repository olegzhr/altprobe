#!/usr/bin/env python3
"""Run the Docker Sandboxes audit laboratory with real or fixture audit records.

Default mode uses a real Docker Sandboxes sandbox: it signs the local ``sbx``
CLI in, creates a shell sandbox, adds scoped allow/deny rules, generates
network traffic, waits for the daemon to finalize the audit JSONL file and
feeds that file into the collector installed from the GitHub release.

``--fixtures`` keeps the offline mode, which stages schema-faithful records and
needs neither a Docker account nor an AI Governance subscription.
"""
import argparse
from datetime import datetime, timezone
import glob
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
from uuid import uuid4

LAB = Path(__file__).resolve().parent
REPO = LAB.parents[1]
OUT = REPO / ".local" / "lab-docker-sandboxes" / "runs"
AUTH_FILE = LAB / ".local" / "sbx-auth.env"
SECRET = re.compile(r"(dckr_pat_[A-Za-z0-9_-]+|sbx_[A-Za-z0-9_-]{12,})")

sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB / "tests"))
sys.path.insert(0, str(LAB.parent / "common"))
sys.path.insert(0, str(LAB.parent))
from lab_support import RELEASE_TAG, release_package_digest, verify_running_release  # noqa: E402
from native_oci import sha256, source_receipt  # noqa: E402
from verify_docker_sandboxes import assert_absent, documents, verify, verify_real  # noqa: E402
from verify_suricata import FIXTURE_ATTEMPTS, FIXTURE_SOURCE_IP, verify_suricata  # noqa: E402


class ReleaseMissingSandboxSource(RuntimeError):
    pass


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def redact(text):
    return SECRET.sub("[REDACTED]", text)


def sbx_binary(explicit):
    if explicit:
        return Path(explicit)
    local = Path(os.environ.get("LOCALAPPDATA", "")) / "DockerSandboxes" / "bin" / "sbx.exe"
    if local.is_file():
        return local
    found = shutil.which("sbx")
    if found:
        return Path(found)
    raise RuntimeError("Docker Sandboxes CLI (sbx) not found; pass --sbx")


def default_audit_dir():
    if os.name == "nt":
        return Path(os.environ["LOCALAPPDATA"]) / "DockerSandboxes" / "sandboxes" / "logs" / "auditkit"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Logs" / "com.docker.sandboxes" / "sandboxes" / "auditkit"
    state = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state")))
    return state / "sandboxes" / "sandboxes" / "auditkit"


def load_auth(path):
    values = {}
    if path and path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    for key in ("SBX_DOCKER_USERNAME", "SBX_DOCKER_PAT", "SBX_DOCKER_PASSWORD"):
        if os.environ.get(key):
            values[key] = os.environ[key]
    return values


def docker_id_from_token(username, secret):
    """Resolve the Docker ID a token belongs to (Hub accepts an email as login)."""
    import urllib.request

    def call(url, data=None, token=None):
        headers = {"content-type": "application/json"}
        if token:
            headers["authorization"] = "Bearer " + token
        request = urllib.request.Request(url, data=data, headers=headers)
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read())

    login = call("https://hub.docker.com/v2/users/login",
                 json.dumps({"username": username, "password": secret}).encode())
    profile = call("https://hub.docker.com/v2/user/", token=login["token"])
    return str(profile.get("username", ""))


class Lab:
    def __init__(self, args, report, run_dir):
        self.args = args
        self.report = report
        self.run_dir = run_dir
        self.sbx = sbx_binary(args.sbx) if not args.fixtures else None
        self.audit_dir = Path(args.audit_dir) if args.audit_dir else default_audit_dir()
        self.sandbox = args.run_id
        self.rules = []
        self.started = False
        self.env = {}

    def sbx_run(self, *arguments, stdin=None, timeout=120, check=False):
        result = subprocess.run([str(self.sbx), "--no-input", *map(str, arguments)], input=stdin,
                                text=True, encoding="utf-8", errors="replace", capture_output=True,
                                timeout=timeout)
        if result.returncode and check:
            raise RuntimeError(redact(f"sbx {' '.join(map(str, arguments[:2]))} failed: "
                                      + (result.stderr or result.stdout).strip()[-800:]))
        return result

    def signed_in(self):
        return self.sbx_run("ls", timeout=60).returncode == 0

    def login(self):
        if self.signed_in():
            self.report["auth"] = "existing session"
            return
        credentials = load_auth(self.args.auth_file)
        username = credentials.get("SBX_DOCKER_USERNAME", "")
        secret = credentials.get("SBX_DOCKER_PAT") or credentials.get("SBX_DOCKER_PASSWORD", "")
        if not username or not secret:
            raise RuntimeError(
                "sbx is not signed in and no credentials were found. Put them in "
                f"{self.args.auth_file} (SBX_DOCKER_USERNAME, SBX_DOCKER_PAT) or export the same "
                "variables. See labs/lab_docker_sandboxes/sbx-auth.env.example")
        source = "file" if self.args.auth_file.is_file() else "environment"
        resolved = ""
        if "@" in username:
            try:
                resolved = docker_id_from_token(username, secret)
            except Exception:  # noqa: BLE001 - the login attempt reports the real error
                resolved = ""
            if resolved:
                username = resolved
                self.report["auth_resolved_id"] = resolved
        result = self.sbx_run("login", "--username", username, "--password-stdin", stdin=secret,
                              timeout=180)
        if result.returncode and "does not match requested username" in (result.stderr + result.stdout):
            try:
                resolved = docker_id_from_token(username, secret)
            except Exception:  # noqa: BLE001
                resolved = ""
            if resolved and resolved != username:
                username = resolved
                self.report["auth_resolved_id"] = resolved
                result = self.sbx_run("login", "--username", username, "--password-stdin",
                                      stdin=secret, timeout=180)
        if result.returncode or not self.signed_in():
            raise RuntimeError(redact("sbx login failed: " + (result.stderr or result.stdout).strip()[-600:]))
        self.report["auth"] = f"password-stdin from {source}"
        self.report["auth_user"] = username

    def create(self):
        arguments = ("create", "shell", "--name", self.sandbox, "--no-progress")
        result = self.sbx_run(*arguments, timeout=900)
        if result.returncode and "has not been initialized" in (result.stderr + result.stdout):
            # A fresh sbx install has no global network baseline yet. The lab
            # sets the documented default and keeps its own rules sandbox-scoped.
            self.sbx_run("policy", "init", self.args.policy_init, timeout=120, check=True)
            self.report["policy_initialized"] = self.args.policy_init
            result = self.sbx_run(*arguments, timeout=900)
        if result.returncode:
            raise RuntimeError(redact("sbx create shell failed: "
                                      + (result.stderr or result.stdout).strip()[-800:]))
        self.report["sandbox"] = self.sandbox

    def add_rule(self, decision, resource):
        self.sbx_run("policy", decision, "network", resource, "--sandbox", self.sandbox,
                     timeout=120, check=True)
        self.rules.append((decision, resource))

    def curl(self):
        for probe in (["curl", "--version"], ["wget", "--version"], ["python3", "--version"]):
            if self.sbx_run("exec", self.sandbox, *probe, timeout=120).returncode == 0:
                return probe[0]
        raise RuntimeError("The sandbox shell image has no curl, wget or python3")

    def fetch(self, tool, url):
        if tool == "curl":
            command = ["curl", "-sS", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", url]
        elif tool == "wget":
            command = ["wget", "-q", "-T", "10", "-O", "/dev/null", url]
        else:
            command = ["python3", "-c",
                       "import urllib.request;urllib.request.urlopen(%r,timeout=10)" % url]
        started = datetime.now(timezone.utc).isoformat()
        result = self.sbx_run("exec", self.sandbox, *command, timeout=120)
        return {"url": url, "exit": result.returncode,
                "started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
                "output": redact((result.stdout + result.stderr).strip())[:300]}

    def generate_traffic(self):
        tool = self.curl()
        self.report["sandbox_tool"] = tool
        blocked = f"{self.sandbox}.invalid"
        self.add_rule("deny", blocked)
        self.add_rule("allow", "example.com")
        attempts = [self.fetch(tool, f"https://{blocked}/"), self.fetch(tool, "https://example.com/")]
        self.report["attempts"] = attempts
        self.report["blocked_host"] = blocked
        permitted = attempts[1]
        if permitted["exit"] != 0 or (tool == "curl" and not re.fullmatch(r"[23]\d\d", permitted["output"])):
            raise RuntimeError("The allowed HTTPS request failed")
        denied = attempts[0]
        if denied["exit"] == 0 and not (tool == "curl" and denied["output"] == "403"):
            raise RuntimeError("The denied HTTPS request succeeded")

    def policy_log(self):
        result = self.sbx_run("policy", "log", "--json", timeout=120)
        if result.returncode:
            return {}
        try:
            document = json.loads(result.stdout)
        except ValueError:
            return {}
        (self.run_dir / "policy-log.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        return document

    def audit_snapshot(self):
        return {Path(path).name for path in glob.glob(str(self.audit_dir / "audit-*.jsonl"))}

    def _records_for(self, path):
        records = []
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return records
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
        return records

    def wait_for_audit(self, before):
        """Wait for a newly finalized file that carries this sandbox's records."""
        deadline = time.monotonic() + self.args.audit_wait
        restarted = False
        started = time.monotonic()
        while time.monotonic() < deadline:
            fresh = [Path(path) for path in glob.glob(str(self.audit_dir / "audit-*.jsonl"))
                     if Path(path).name not in before]
            if fresh:
                ours = [path for path in fresh
                        if any(record.get("sandbox_id") == self.sandbox for record in self._records_for(path))]
                if ours:
                    return sorted(fresh)
            if not restarted and time.monotonic() - started > 20:
                # The daemon finalizes the current .tmp file on a clean shutdown.
                self.sbx_run("daemon", "restart", timeout=180)
                restarted = True
                self.report["daemon_restarted"] = True
            time.sleep(5)
        return []

    def stage_real_audit(self, files):
        target = self.run_dir / "audit"
        target.mkdir(exist_ok=True)
        for path in files:
            shutil.copyfile(path, target / path.name)
        records = []
        for path in sorted(target.glob("audit-*.jsonl")):
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if record.get("audit_event_id"):
                    records.append(record)
        mine = [record for record in records if record.get("sandbox_id") == self.sandbox]
        # Docker reuses one audit session for several sandboxes, so only records
        # that name this sandbox can be attributed to the run. Session lifecycle
        # records without sandbox_id are counted, not asserted.
        ids = sorted({record["audit_event_id"] for record in mine})
        self.report["audit_files"] = [{"name": path.name, "sha256": sha256(path)} for path in
                                      sorted(target.glob("audit-*.jsonl"))]
        self.report["audit_records"] = len(records)
        self.report["audit_records_other_sandboxes"] = sum(
            1 for record in records
            if record.get("sandbox_id") and record.get("sandbox_id") != self.sandbox)
        self.report["audit_session_records"] = sum(1 for record in records if not record.get("sandbox_id"))
        self.report["audit_event_ids"] = len(ids)
        return ids

    def cleanup_sandbox(self):
        for decision, resource in reversed(self.rules):
            self.sbx_run("policy", "rm", "network", "--sandbox", self.sandbox, "--resource", resource,
                         timeout=120)
        # `sbx rm` asks for confirmation; without --force it fails in headless mode.
        self.sbx_run("stop", self.sandbox, timeout=120)
        removed = self.sbx_run("rm", self.sandbox, "--force", timeout=300)
        if removed.returncode:
            raise RuntimeError(redact("sbx rm failed: "
                                      + (removed.stderr or removed.stdout).strip()[-400:]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", default=datetime.now(timezone.utc).strftime("ds-%Y%m%d-%H%M%S-") + uuid4().hex[:6])
    parser.add_argument("--os-port", type=int, default=0)
    parser.add_argument("--image", default="altprobe-lab-docker-sandboxes:local")
    parser.add_argument("--sbx", help="Path to the sbx CLI")
    parser.add_argument("--auth-file", type=Path, default=AUTH_FILE,
                        help="Credentials file with SBX_DOCKER_USERNAME and SBX_DOCKER_PAT")
    parser.add_argument("--audit-dir", help="Docker Sandboxes auditkit directory")
    parser.add_argument("--audit-wait", type=int, default=360, help="Seconds to wait for a finalized file")
    parser.add_argument("--policy-init", default="balanced", choices=("allow-all", "balanced", "deny-all"),
                        help="Global network baseline to set when sbx has none (default: balanced)")
    parser.add_argument("--fixtures", action="store_true", help="Offline mode: stage fixture records")
    parser.add_argument("--suricata-eve", type=Path,
                        help="Suricata eve.jsonl captured on the sandbox egress path")
    parser.add_argument("--suricata-source-ip", type=ip_address,
                        help="Source address of sandbox proxy traffic as seen by Suricata")
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()

    if args.suricata_eve and not args.fixtures and args.suricata_source_ip is None:
        parser.error("--suricata-eve requires --suricata-source-ip for a real capture")
    if not re.fullmatch(r"ds-[a-z0-9][a-z0-9.-]{2,60}", args.run_id):
        parser.error("Use a lowercase run ID starting with ds-, at most 63 characters")

    run_dir = OUT / args.run_id
    if (run_dir / "run.json").exists():
        parser.error(f"run ID already used: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=True)
    print(f"Run directory: {run_dir}", flush=True)
    report = {"run_id": args.run_id, "mode": "fixtures" if args.fixtures else "real",
              "started_at": datetime.now(timezone.utc).isoformat(), "status": "RUNNING"}

    def save():
        (run_dir / "run.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    save()
    os_port = args.os_port or free_port()
    compose_files = ["-f", str(LAB / "docker-compose.yaml")]
    if not args.fixtures:
        compose_files += ["-f", str(LAB / "docker-compose.real.yaml")]
    env = {**os.environ,
           "LAB_RUN_ID": args.run_id,
           "LAB_RUN_DIR": str(run_dir).replace("\\", "/"),
           "LAB_OS_PORT": str(os_port),
           "LAB_PROJECT_ID": "docker-sandboxes-" + args.run_id,
           "LAB_COMPOSE_PROJECT": "af-docker-sandboxes-" + args.run_id,
           "LAB_ALTPROBE_IMAGE": args.image,
           "LAB_AUDIT_DIR": str(args.audit_dir or default_audit_dir()).replace("\\", "/")}
    compose = ["docker", "compose", "-p", env["LAB_COMPOSE_PROJECT"], *compose_files]
    os_url = f"http://127.0.0.1:{os_port}"
    def command(*arguments, timeout=120, check=True):
        return subprocess.run([str(item) for item in [*compose, *arguments]], cwd=LAB, env=env, text=True,
                              encoding="utf-8", errors="replace", capture_output=True,
                              timeout=timeout, check=check)

    def run_docker(*arguments):
        return subprocess.run(["docker", *arguments], cwd=LAB, env=env, text=True, encoding="utf-8",
                              errors="replace", capture_output=True, timeout=60, check=True).stdout.strip()

    started = False
    sandbox_created = False
    try:
        (run_dir / "state").mkdir()
        package_sha256 = release_package_digest(expected=env.get("ALTPROBE_PACKAGE_SHA256", ""))
        env["ALTPROBE_PACKAGE_SHA256"] = package_sha256
        report.update(checkout=source_receipt(REPO), release_tag=RELEASE_TAG, package_sha256=package_sha256,
                      lab_sha256={name: sha256(LAB / name) for name in
                                  ("docker-compose.yaml", "docker-compose.real.yaml", "run.py",
                                   "tests/verify_docker_sandboxes.py", "tests/verify_suricata.py",
                                   "fixtures/stage-a.jsonl", "fixtures/stage-b.jsonl", "fixtures/suricata-eve.jsonl")},
                      opensearch_url=os_url, os_port=os_port)
        save()
        with (run_dir / "compose-build.log").open("w", encoding="utf-8") as log:
            subprocess.run([*compose, "build", "altprobe"], cwd=LAB, env=env, text=True,
                           stdout=log, stderr=subprocess.STDOUT, timeout=420, check=True)
        marker = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", args.image, "-c",
             "grep -q 'docker_sandboxes_dir:' /etc/altprobe/altprobe.yaml && "
             "grep -aq 'SOURCES_DOCKER_SANDBOXES_DIR' /usr/local/bin/altprobe || exit 42"],
            cwd=LAB, env=env, text=True, capture_output=True, timeout=60,
        )
        if marker.returncode == 42:
            raise ReleaseMissingSandboxSource(f"GitHub Release {RELEASE_TAG} has no Docker Sandboxes collector")
        marker.check_returncode()
        lab = Lab(args, report, run_dir)

        if args.fixtures:
            (run_dir / "fixtures").mkdir()
            for name in ("stage-a.jsonl", "stage-b.jsonl"):
                text = (LAB / "fixtures" / name).read_text(encoding="utf-8")
                (run_dir / "fixtures" / name).write_text(text.replace("{{run_id}}", args.run_id), encoding="utf-8")
            stage_plan = "fixtures"
        else:
            started = False
            report["sbx"] = {"path": str(lab.sbx),
                             "version": lab.sbx_run("--version", timeout=60).stdout.strip()}
            lab.login()
            before = lab.audit_snapshot()
            lab.create()
            sandbox_created = True
            lab.generate_traffic()
            lab.policy_log()
            files = lab.wait_for_audit(before)
            if not files:
                report["policy_log"] = (run_dir / "policy-log.json").is_file()
                raise RuntimeError(
                    "No finalized audit-*.jsonl appeared in " + str(lab.audit_dir) +
                    ". Docker AI Governance writes structured audit files only for governed users "
                    "with local audit delivery; check the subscription and the audit delivery "
                    "setting, or run with --fixtures")
            ids = lab.stage_real_audit(files)
            if not ids:
                raise RuntimeError("The finalized audit files contain no records for this sandbox")
            lab.cleanup_sandbox()
            sandbox_created = False
            stage_plan = "real"

        started = True
        with (run_dir / "compose-up.log").open("w", encoding="utf-8") as log:
            subprocess.run([*compose, "up", "-d", "--no-build", "--wait", "--wait-timeout", "240"],
                           cwd=LAB, env=env, text=True, stdout=log, stderr=subprocess.STDOUT,
                           timeout=300, check=True)
        identifiers = command("ps", "-q").stdout.split()
        images = run_docker("inspect", "--format", "{{.Config.Image}} {{.Image}}", *identifiers)
        report["service_images"] = sorted({line.strip() for line in images.splitlines() if line.strip()})

        probe_container = command("ps", "-q", "altprobe").stdout.strip()
        report["altprobe_release"] = verify_running_release(probe_container, package_sha256, run_docker=run_docker)

        if stage_plan == "fixtures":
            command("cp", str(run_dir / "fixtures" / "stage-a.jsonl"), "altprobe:/audit/audit-01.tmp")
            assert_absent(os_url, args.run_id, ["net-deny", "http-deny", "session-start"], window=5)
            command("exec", "-T", "altprobe", "mv", "/audit/audit-01.tmp", "/audit/audit-01.jsonl")
            command("cp", str(run_dir / "fixtures" / "stage-b.jsonl"), "altprobe:/audit/audit-02.jsonl")
            report["findings"] = verify(os_url, args.run_id)
            checkpoint = command("exec", "-T", "altprobe", "cat", "/state/audit.done").stdout
            report["checkpoint"] = sorted({line.strip() for line in checkpoint.splitlines() if line.strip()})
            before = len(documents(os_url, args.run_id))
            command("restart", "altprobe", timeout=90)
            time.sleep(10)
            after = len(documents(os_url, args.run_id))
            report["restart_documents"] = {"before": before, "after": after}
            if before != after:
                raise RuntimeError("A restarted collector replayed completed audit files")
        else:
            report["findings"] = verify_real(os_url, run_dir, report.get("blocked_host"))

        eve = args.suricata_eve
        if eve is None and args.fixtures and (LAB / "fixtures" / "suricata-eve.jsonl").is_file():
            eve = LAB / "fixtures" / "suricata-eve.jsonl"
        if eve is not None:
            if not eve.is_file():
                raise RuntimeError(f"Suricata evidence is missing: {eve}")
            (run_dir / "suricata").mkdir(exist_ok=True)
            shutil.copyfile(eve, run_dir / "suricata" / "eve.jsonl")
            archived = run_dir / "suricata" / "eve.jsonl"
            report["findings"]["suricata"] = verify_suricata(
                archived, "example.com", report.get("blocked_host", "example.invalid"),
                str(args.suricata_source_ip or FIXTURE_SOURCE_IP),
                FIXTURE_ATTEMPTS if args.fixtures else report["attempts"],
            )
            report["findings"]["suricata"].update(sha256=sha256(archived),
                                                   source="fixture" if args.fixtures else "live-capture")
        else:
            report["findings"]["suricata"] = "not-provided"

        if verify_running_release(probe_container, package_sha256, run_docker=run_docker) != report["altprobe_release"]:
            raise RuntimeError("Altprobe binary changed during the lab")
        report["status"] = "PASS"
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, AssertionError) as error:
        message = redact(str(error))
        blocked = isinstance(error, ReleaseMissingSandboxSource) or "No finalized audit" in message
        report.update(status="BLOCKED" if blocked else "FAIL", error=message)
        print(f"{report['status']}: {message}", file=sys.stderr)
    finally:
        if sandbox_created:
            try:
                lab.cleanup_sandbox()
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                report["sandbox_cleanup_error"] = redact(str(error))
        if started:
            logs = command("logs", "--no-color", check=False, timeout=30)
            (run_dir / "compose.log").write_text(logs.stdout + logs.stderr, encoding="utf-8")
            if not args.keep:
                cleanup = command("down", check=False, timeout=120)
                (run_dir / "cleanup.log").write_text(cleanup.stdout + cleanup.stderr, encoding="utf-8")
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        save()
    print(f"{report['status']} {run_dir / 'run.json'}", flush=True)
    return 0 if report["status"] == "PASS" else (2 if report["status"] == "BLOCKED" else 1)


if __name__ == "__main__":
    sys.exit(main())
