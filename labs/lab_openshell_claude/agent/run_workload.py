#!/usr/bin/env python3
"""Run Claude Code with Prempti and its Falco coding_agent sensor inside a microVM."""
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import time

from mock_anthropic import MODEL, start


def execute(args, env, timeout=15):
    return subprocess.run(args, env=env, stdin=subprocess.DEVNULL, text=True, capture_output=True,
                          timeout=timeout)


def run():
    run_id = os.environ["LAB_RUN_ID"]
    home = Path("/sandbox")
    workspace = home / "workspace"
    evidence = home / "evidence"
    workspace.mkdir(parents=True, exist_ok=True)
    evidence.mkdir(parents=True, exist_ok=True)
    fixture = workspace / f"lab-prempti-{run_id}.txt"
    expected = f"PREMPTI_LAB_READ_{run_id}"
    fixture.write_text(expected + "\n", encoding="ascii")

    with tarfile.open("/usr/local/share/openshell-claude/prempti.tar.gz", "r:gz") as archive:
        archive.extractall(home, filter="data")
    prefix = home / ".prempti"
    (home / "prempti-0.2.1-linux-x86_64").rename(prefix)
    (prefix / "run").mkdir()
    (prefix / "log").symlink_to(evidence, target_is_directory=True)

    env = dict(os.environ, HOME=str(home), PATH="/usr/local/bin:/usr/bin:/bin")
    ctl = str(prefix / "bin" / "premptictl")
    claude = "/usr/local/bin/claude"
    versions = {}
    for name, app in (("claude", claude), ("prempti", ctl), ("falco", str(prefix / "bin" / "falco"))):
        version = execute([app, "--version"], env)
        version.check_returncode()
        versions[name] = version.stdout.splitlines()[0]
    versions["guest"] = {
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
    }
    (evidence / "versions.json").write_text(json.dumps(versions, indent=2) + "\n", encoding="utf-8")
    trace = []
    with (evidence / "prempti-supervisor.log").open("w") as log:
        supervisor = subprocess.Popen([ctl, "daemon", "--prefix", str(prefix)],
                                      env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(40):
                if supervisor.poll() is not None:
                    raise RuntimeError("Prempti supervisor exited during startup")
                try:
                    health = execute([ctl, "health"], env, timeout=3)
                except subprocess.TimeoutExpired:
                    continue
                if health.returncode == 0:
                    (evidence / "prempti-health.log").write_text(health.stdout + health.stderr, encoding="utf-8")
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("Prempti did not become ready")

            hook = execute([ctl, "hook", "status"], env)
            (evidence / "prempti-hook.log").write_text(hook.stdout + hook.stderr, encoding="utf-8")
            hook.check_returncode()
            settings = (home / ".claude" / "settings.json").read_text(encoding="utf-8")
            (evidence / "claude-settings.json").write_text(settings, encoding="utf-8")
            if "claude-interceptor" not in settings:
                raise RuntimeError("Prempti did not register the Claude Code hook")

            with start(str(fixture), expected, trace) as server:
                mock_url = f"http://127.0.0.1:{server.server_port}"
                env.update(ANTHROPIC_BASE_URL=mock_url, ANTHROPIC_API_KEY="prempti-lab-fixture-key",
                           CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1")
                try:
                    result = execute([
                        claude, "-p", "--model", MODEL, "--output-format", "json",
                        "--tools", "Read", "--allowedTools", "Read",
                        "--setting-sources", "user", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
                        "--max-turns", "4", "--no-session-persistence",
                        f"Use the Read tool to read {fixture}. Reply with its single line of text.",
                    ], env, timeout=75)
                finally:
                    server.shutdown()
                    (evidence / "mock.json").write_text(
                        json.dumps({"provider": mock_url, "steps": trace}, indent=2) + "\n", encoding="utf-8")
                (evidence / "claude.json").write_text(result.stdout, encoding="utf-8")
                (evidence / "claude.stderr.log").write_text(result.stderr, encoding="utf-8")
                result.check_returncode()
                response = json.loads(result.stdout)
                if ("read_result_confirmed" not in trace or response.get("is_error")
                        or expected not in response.get("result", "")):
                    raise RuntimeError("Claude Code did not return the mock-confirmed file read")
                print(f"Claude Code read the synthetic fixture for {run_id}", flush=True)
        finally:
            if supervisor.poll() is None:
                supervisor.terminate()
                try:
                    supervisor.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    supervisor.kill()
                    supervisor.wait()


if __name__ == "__main__":
    run()
