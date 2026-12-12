#!/usr/bin/env python3
"""Run the Falco/gVisor laboratory against a dedicated native Docker daemon."""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

sys.dont_write_bytecode = True
from tests.verify_falco import verify

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
from native_oci import ports, sha256, source_receipt, stage_libraries


LAB = Path(__file__).resolve().parent
REPO = LAB.parents[1]
OUT = REPO / ".local" / "lab-falco" / "runs"
NATIVE = Path("/run/alertflex-falco-lab")


def command(args, *, env=None, capture=True, check=True, timeout=60):
    return subprocess.run(
        [str(arg) for arg in args], cwd=LAB, env=env, text=True,
        encoding="utf-8", errors="replace", timeout=timeout, check=check,
        capture_output=capture,
    )


def listening(path):
    with Path("/proc/net/unix").open() as table:
        return any(len(fields := line.split()) >= 8 and
                   fields[3] == "00010000" and fields[7] == str(path) for line in table)


def wait_for(predicate, description, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {description}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="Altprobe built from the current checkout")
    parser.add_argument("--falco", default=Path("/usr/local/bin/falco-0.43.0"), type=Path)
    parser.add_argument("--docker-host", default=f"unix://{NATIVE / 'docker.sock'}")
    parser.add_argument("--trace-config", default=NATIVE / "pod-init.json", type=Path)
    parser.add_argument("--gvisor-root", default=NATIVE / "docker/runtime-runc/moby", type=Path)
    parser.add_argument("--runtime", default="runsc-falco")
    parser.add_argument("--run-id", default=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid4().hex[:6])
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,35}", args.run_id):
        parser.error("Use a lowercase run ID of at most 36 characters")
    if not args.docker_host.startswith("unix:///"):
        parser.error("Use a local native Docker Unix socket")
    if not args.binary.is_file() or not args.falco.is_file():
        parser.error("Provide the native Altprobe and Falco binaries")
    if not args.trace_config.is_file():
        parser.error("Run setup-native-docker.sh before running the lab")

    binary = args.binary.resolve(strict=True)
    trace = json.loads(args.trace_config.read_text(encoding="utf-8"))
    trace_socket = Path(trace["trace_session"]["sinks"][0]["config"]["endpoint"])
    with (args.trace_config.parent / "lab.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if listening(trace_socket):
            raise RuntimeError(f"Another Falco process is listening on {trace_socket}")
        return run_lab(args, binary, trace, trace_socket)


def run_lab(args, binary, trace, trace_socket):
    run_dir = OUT / args.run_id
    run_dir.mkdir(parents=True)
    print(f"Run directory: {run_dir}", flush=True)
    report = {
        "run_id": args.run_id,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "status": "RUNNING",
    }

    def save():
        (run_dir / "run.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    save()
    os_port, transport_port = ports()
    env = {**os.environ,
           "LAB_RUN_ID": args.run_id,
           "LAB_RUN_DIR": str(run_dir),
           "LAB_ALTPROBE_BINARY": str(binary),
           "LAB_RUNTIME": args.runtime,
           "LAB_OS_PORT": str(os_port),
           "LAB_TRANSPORT_PORT": str(transport_port)}
    for setting in ("DOCKER_CONTEXT", "DOCKER_HOST"):
        env.pop(setting, None)
    docker = ["docker", "--host", args.docker_host]
    compose = [*docker, "compose", "-p", "af-falco-" + args.run_id, "-f", LAB / "compose.yaml"]
    events = run_dir / "events.jsonl"
    fixture = run_dir / "fixtures"
    falco = None
    workload = ""
    compose_attempted = False

    try:
        info = command([*docker, "info", "--format", "{{json .}}"], env=env).stdout
        server = json.loads(info)
        if "docker-desktop" in server["Name"].lower():
            raise RuntimeError("The configured socket points to Docker Desktop")
        runtime = server["Runtimes"].get(args.runtime, {})
        runsc = Path(runtime.get("path", "")).resolve()
        if not runsc.is_file() or not os.access(runsc, os.X_OK):
            raise RuntimeError(f"Docker runtime {args.runtime} has no executable local runsc")
        report.update(
            docker={"name": server["Name"], "version": server["ServerVersion"],
                    "root": server["DockerRootDir"], "host": args.docker_host},
            source=source_receipt(REPO),
            altprobe_sha256=sha256(binary),
            falco_sha256=sha256(args.falco),
            runsc_sha256=sha256(runsc),
            runsc_version=command([runsc, "--version"]).stdout.splitlines()[0],
            trace_config_sha256=sha256(args.trace_config),
            tracepoints=[point["name"] for point in trace["trace_session"]["points"]],
        )
        report["falco_version"] = command([args.falco, "--version"]).stdout.splitlines()[0]
        if "0.43." not in report["falco_version"]:
            raise RuntimeError("Use a Falco 0.43.x binary with the gVisor engine")
        for file in ("compose.yaml", "falco/falco.yaml", "falco/rules.yaml", "workload/workload.py",
                     "setup-native-docker.sh", "run.py", "tests/verify_falco.py"):
            report.setdefault("lab_sha256", {})[file] = sha256(LAB / file)
        report["opensearch_url"] = f"http://127.0.0.1:{os_port}"
        save()
        stage_libraries(binary, run_dir / "lib")
        events.touch(exist_ok=False)
        fixture.mkdir(mode=0o755)
        sample = fixture / f"falco-gvisor-sensitive-{args.run_id}.txt"
        sample.write_text(f"Synthetic Falco fixture {args.run_id}\n", encoding="utf-8")
        sample.chmod(0o644)

        compose_attempted = True
        with (run_dir / "compose-up.log").open("w") as log:
            subprocess.run(
                [str(arg) for arg in [*compose, "up", "-d", "--wait", "--wait-timeout", "145",
                                      "opensearch", "altprobe"]],
                cwd=LAB, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=170, check=True,
            )

        ready_probe = (
            'for fd in /proc/1/fd/*; do '
            '[ "$(readlink "$fd")" = /var/log/falco/events.jsonl ] && exit 0; done; exit 1'
        )
        wait_for(lambda: command([*compose, "exec", "-T", "altprobe", "sh", "-c", ready_probe],
                                 env=env, check=False).returncode == 0, "Altprobe to open the Falco file")
        probe_hash_cmd = [*compose, "exec", "-T", "altprobe", "sha256sum", "/opt/altprobe/altprobe"]
        report["runtime_altprobe_sha256"] = command(probe_hash_cmd, env=env).stdout.split()[0]
        report["service_images"] = {}
        for service in ("opensearch", "altprobe"):
            container = command([*compose, "ps", "-q", service], env=env).stdout.strip()
            report["service_images"][service] = command([
                *docker, "inspect", "--format", "{{.Image}}", container
            ], env=env).stdout.strip()
        if report["runtime_altprobe_sha256"] != report["altprobe_sha256"]:
            raise RuntimeError("Altprobe binary in the container differs from the native build")

        with tempfile.TemporaryDirectory(prefix="falco-tools-", dir=args.trace_config.parent) as tool_dir:
            (Path(tool_dir) / "runsc").symlink_to(runsc)
            falco_env = {**env, "PATH": tool_dir + os.pathsep + env["PATH"]}
            with (run_dir / "falco.log").open("w") as log:
                falco = subprocess.Popen(
                    [str(args.falco.resolve()), "-c", "falco/falco.yaml",
                     "-o", f"engine.gvisor.config={args.trace_config}",
                     "-o", f"engine.gvisor.root={args.gvisor_root}",
                     "-o", f"file_output.filename={events}"],
                    cwd=LAB, env=falco_env, stdout=log, stderr=subprocess.STDOUT,
                )

                def falco_ready():
                    if falco.poll() is not None:
                        raise RuntimeError("Falco exited while opening the gVisor engine")
                    return listening(trace_socket)

                wait_for(falco_ready, "the native Falco gVisor socket")
                created = command([*compose, "run", "-d", "--no-deps", "workload"], env=env)
                (run_dir / "workload-start.log").write_text(created.stderr, encoding="utf-8")
                workload = created.stdout.strip().splitlines()[-1]
                if not re.fullmatch(r"[0-9a-f]{12,64}", workload):
                    raise RuntimeError("Docker Compose did not return a workload container ID")
                status = command([*docker, "wait", workload], env=env, timeout=45).stdout.strip()
                log = command([*docker, "logs", workload], env=env)
                (run_dir / "workload.log").write_text(log.stdout + log.stderr, encoding="utf-8")
                observed = command([*docker, "inspect", "--format",
                                    "{{.HostConfig.Runtime}} {{.Image}}", workload], env=env).stdout.split()
                report["workload"] = {"container": workload, "runtime": observed[0],
                                      "image_id": observed[1], "exit": status}
                if status != "0" or observed[0] != args.runtime:
                    raise RuntimeError(f"Workload failed or used the wrong runtime: {report['workload']}")
                if not falco_ready():
                    raise RuntimeError("Falco stopped listening during the workload")
                report["findings"] = verify(events, report["opensearch_url"], args.run_id, 35)
                if falco.poll() is not None:
                    raise RuntimeError("Falco exited during verification")
                falco.send_signal(signal.SIGTERM)
                if falco.wait(timeout=12) != 0:
                    raise RuntimeError("Falco failed to stop cleanly")

        if (command(probe_hash_cmd, env=env).stdout.split()[0] != report["altprobe_sha256"]
                or sha256(binary) != report["altprobe_sha256"]):
            raise RuntimeError("Altprobe binary changed during the lab")
        report["status"] = "PASS"
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError) as error:
        report.update(status="FAIL", error=str(error))
        print(f"FAIL: {error}", file=sys.stderr)
    finally:
        if falco is not None and falco.poll() is None:
            falco.terminate()
            try:
                falco.wait(timeout=12)
            except subprocess.TimeoutExpired:
                falco.kill()
                falco.wait()
        if compose_attempted:
            logs = command([*compose, "logs", "--no-color"], env=env, check=False, timeout=15)
            (run_dir / "compose.log").write_text(logs.stdout + logs.stderr, encoding="utf-8")
            if workload:
                command([*docker, "rm", "-f", workload], env=env, check=False, timeout=20)
            cleanup = command([*compose, "down"], env=env, check=False, timeout=70)
            (run_dir / "cleanup.log").write_text(cleanup.stdout + cleanup.stderr, encoding="utf-8")
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        save()
    print(f"{report['status']} {run_dir / 'run.json'}", flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
