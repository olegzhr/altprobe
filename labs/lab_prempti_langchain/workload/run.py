"""Run a real LangChain workflow with a local fake chat model and Prempti."""

from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import time

from langchain_core.language_models.fake_chat_models import FakeListChatModel
from langchain_core.tools import tool

import prempti_langchain


def workload(evidence):
    run_id = os.environ["LAB_RUN_ID"]
    path = Path("/tmp") / f"langchain-{run_id}.txt"
    value = f"LANGCHAIN_LOCAL_FIXTURE_{run_id}"
    path.write_text(value, encoding="utf-8")

    @tool
    def read_fixture(path: str) -> str:
        """Read the synthetic fixture."""
        return Path(path).read_text(encoding="utf-8")

    @tool
    def review_fixture(text: str) -> str:
        """Review the mock model result."""
        return text

    @tool
    def fail_fixture() -> str:
        """Exercise the tool failure callback."""
        raise ValueError("synthetic tool failure")

    handler = prempti_langchain.PremptiCallbackHandler(session_id=run_id, file_read_tools={"read_fixture": "path"}, timeout=3)
    config = {"callbacks": [handler]}
    input_text = read_fixture.invoke({"path": str(path)}, config=config)
    output = FakeListChatModel(responses=[value]).invoke(input_text, config=config)
    result = review_fixture.invoke({"text": output.content}, config=config)
    try:
        fail_fixture.invoke({}, config=config)
    except ValueError:
        pass
    else:
        raise RuntimeError("The fixture tool did not report its expected failure")
    if result != value:
        raise RuntimeError("The LangChain workload did not complete its fixture workflow")
    (evidence / "workload.json").write_text(json.dumps({
        "session_id": run_id, "file": str(path), "langchain_core": version("langchain-core"),
        "model": "FakeListChatModel", "fixture_passed": True,
        "adapter_sha256": sha256(Path(prempti_langchain.__file__).read_bytes()).hexdigest(),
    }), encoding="utf-8")


def main():
    home = Path.home()
    home.mkdir(mode=0o700)
    evidence = Path("/evidence")
    with tarfile.open("/lab-tools/prempti.tar.gz", "r:gz") as archive:
        archive.extractall(home, filter="data")
    extracted = [entry for entry in home.iterdir()
                 if entry.is_dir() and entry.name.startswith("prempti-")]
    if len(extracted) != 1:
        raise RuntimeError("Prempti archive must contain one distribution directory")
    prefix = home / ".prempti"
    extracted[0].rename(prefix)
    (prefix / "run").mkdir()
    (prefix / "log").symlink_to(evidence, target_is_directory=True)
    guardrails = os.environ.get("LAB_URL_GUARD") == "1"
    config = prefix / "config/falco.coding_agents_plugin.yaml"
    mode = "guardrails" if guardrails else "monitor"
    setup, changed = re.subn(r"(?m)^([ \t]*)mode:.*$", rf"\1mode: {mode}", config.read_text(encoding="utf-8"))
    if changed != 1:
        raise RuntimeError("Prempti archive must contain one explicit broker mode")
    config.write_text(setup, encoding="utf-8")
    user_rules = prefix / "rules/user"
    user_rules.mkdir(exist_ok=True)
    if guardrails:
        if Path("/lab-tools/libcoding_agent.so").is_file():
            shutil.copyfile("/lab-tools/libcoding_agent.so", prefix / "share/libcoding_agent.so")
            shutil.copyfile("/lab-tools/rules/seen.yaml", prefix / "rules/seen.yaml")
            shutil.copyfile("/lab-tools/rules/default/coding_agents_rules.yaml",
                            prefix / "rules/default/coding_agents_rules.yaml")
        shutil.copyfile("/lab/url_guard.yaml", user_rules / "langchain-url-guard.yaml")
    else:
        shutil.copyfile("/lab/review.yaml", user_rules / "langchain-review.yaml")
    ctl = prefix / "bin/premptictl"
    with (evidence / "prempti-supervisor.log").open("w") as log:
        supervisor = subprocess.Popen([ctl, "daemon", "--prefix", prefix], stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(40):
                if supervisor.poll() is not None:
                    raise RuntimeError("Prempti stopped before the LangChain workload started")
                if subprocess.run([ctl, "health"], capture_output=True, timeout=4).returncode == 0:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("Prempti did not become ready")
            if guardrails:
                from url_guard_workload import workload as check_url_guard
                check_url_guard(evidence, os.environ["LAB_RUN_ID"])
            else:
                workload(evidence)
        finally:
            if supervisor.poll() is None:
                supervisor.terminate()
                try:
                    supervisor.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    supervisor.kill()
                    supervisor.wait()


if __name__ == "__main__":
    main()
