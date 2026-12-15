#!/usr/bin/env python3
"""Run LangChain, Prempti, Falco, released Altprobe and OpenSearch."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time
from urllib.error import URLError
from urllib.request import build_opener, ProxyHandler, Request
from uuid import uuid4


LAB = Path(__file__).resolve().parent
REPO = LAB.parents[1]
sys.path[:0] = [str(LAB.parent), str(LAB.parent / "common"), str(LAB.parent / "lab_prempti_claude")]
from lab_support import falco_comparable_fields, release_package_digest, verify_running_release
from native_oci import ports, sha256
from prepare import CACHE, download

PREMPTI_VERSION = "0.3.0"
PREMPTI = f"prempti-{PREMPTI_VERSION}-linux-x86_64.tar.gz"
PREMPTI_URL = f"https://github.com/olegzhr/prempti/releases/download/v{PREMPTI_VERSION}/{PREMPTI}"
PREMPTI_SHA256 = "86fa809601a12b1deec3b21016219fdc9e5da40f4fa1be15e2e646ece0a99066"


class ReleaseMissingLangChainMapping(RuntimeError):
    pass


def falco_records(path):
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if "{" not in line:
            continue
        try:
            event = json.loads(line[line.index("{"):])
        except ValueError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def falco_events(path, run_id):
    return [event for event in falco_records(path)
            if event.get("output_fields", {}).get("agent.name") == "langchain"
            and event.get("output_fields", {}).get("agent.session_id") == run_id]


def prempti_archive_hashes(archive):
    suffixes = {
        "plugin": "share/libcoding_agent.so",
        "seen": "rules/seen.yaml",
        "default": "rules/default/coding_agents_rules.yaml",
    }
    found = {}
    with tarfile.open(archive, "r:gz") as package:
        for member in package.getmembers():
            if not member.isfile():
                continue
            for key, suffix in suffixes.items():
                if not member.name.endswith(suffix):
                    continue
                data = package.extractfile(member)
                if data is None:
                    raise RuntimeError(f"Prempti archive member is not readable: {member.name}")
                digest = hashlib.sha256()
                for chunk in iter(lambda: data.read(1024 * 1024), b""):
                    digest.update(chunk)
                found[key] = digest.hexdigest()
    if set(found) != set(suffixes):
        raise RuntimeError("Prempti archive must contain its plugin, default rules and seen rule")
    return found


def expected_events(evidence, run_id):
    result = json.loads((evidence / "workload.json").read_text(encoding="utf-8"))
    if result["session_id"] != run_id or not result["fixture_passed"]:
        raise AssertionError("LangChain workload did not complete")
    events = falco_events(evidence / "falco.log", run_id)
    expected = {}
    routes = {"ModelEnd": 6003, "ToolError": 6003, "FileReadStart": 1001}
    for rule in events:
        fields = rule["output_fields"]
        hook = fields.get("agent.hook_event_name")
        tags = rule.get("tags", [])
        if "coding_agent_seen" in tags and hook in routes:
            expected[hook] = (rule, routes[hook])
        if rule.get("rule") == "LangChain lab review marker" and "coding_agent_ask" in tags:
            expected["review"] = (rule, 2004)
    if set(expected) != set(routes) | {"review"}:
        raise AssertionError(f"Missing Falco evidence: {sorted((set(routes) | {'review'}) - expected.keys())}")
    private = f"LANGCHAIN_LOCAL_FIXTURE_{run_id}"
    if any(private in json.dumps(event) for event in events):
        raise AssertionError("Prompt, tool argument or result content reached Falco")
    return result, expected


def verify(evidence, run_id, port, timeout=40):
    result, expected = expected_events(evidence, run_id)
    opener = build_opener(ProxyHandler({}))
    request = Request(f"http://127.0.0.1:{port}/ocsf-*/_search", data=b'{"size":100}',
                      headers={"Content-Type": "application/json"})
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with opener.open(request, timeout=3) as response:
                hits = json.load(response)["hits"]["hits"]
        except (URLError, OSError):
            time.sleep(0.5)
            continue
        docs = {}
        for key, (event, cls) in expected.items():
            for hit in hits:
                doc = hit["_source"]
                fields = doc.get("unmapped", {}).get("falco", {}).get("output_fields")
                if fields != falco_comparable_fields(event["output_fields"]):
                    continue
                if cls != 2004 and doc["class_uid"] == 2004:
                    raise ReleaseMissingLangChainMapping("Published Altprobe does not map LangChain activity classes yet")
                if doc["class_uid"] != cls or f"-{cls}-" not in hit["_index"]:
                    raise AssertionError(f"Wrong OCSF class or index for {key}")
                if key == "FileReadStart" and (doc.get("activity_id"), doc.get("status_id"), doc["file"]["path"]) != (2, 0, result["file"]):
                    raise AssertionError("File read attempt did not retain its path or unknown outcome")
                if key in ("ModelEnd", "ToolError") and doc.get("status_id") != (1 if key == "ModelEnd" else 2):
                    raise AssertionError(f"Wrong OCSF outcome for {key}")
                if key == "review" and doc.get("finding_info", {}).get("title") != event["rule"]:
                    raise AssertionError("The review alert did not retain its finding title")
                docs[key] = {"class_uid": cls, "index": hit["_index"], "id": hit["_id"]}
                break
        if docs.keys() == expected.keys():
            return docs
        time.sleep(0.5)
    raise AssertionError("OpenSearch did not return every expected LangChain document")


def verify_url_guard(evidence, run_id, plugin_sha256, seen_sha256, default_rules_sha256):
    result = json.loads((evidence / "url-guard.json").read_text(encoding="utf-8"))
    if (result["session_id"] != run_id or result["loaded_plugin_sha256"] != plugin_sha256
            or result.get("seen_rules_sha256") != seen_sha256
            or result.get("default_rules_sha256") != default_rules_sha256):
        raise AssertionError("The tested workload, Prempti plugin or rules do not match the run")
    records = falco_records(evidence / "falco.log")
    session_records = [event for event in records
                       if event.get("output_fields", {}).get("agent.session_id") == run_id]
    url_events = [event for event in session_records
                  if event.get("output_fields", {}).get("tool.input_url")]
    audit = {event["output_fields"]["tool.use_id"]: event["output_fields"]["tool.input_url"]
             for event in session_records if event.get("rule") == "LangChain fixture URL checked"}
    expected_urls = {
        result["allowed"]: "/allowed",
        result["denied"]: "/blocked",
        result["imds"]: "169.254.169.254/latest/meta-data/",
        result["ioc"]: "pastebin.com/raw/abc123",
    }
    for call_id, suffix in expected_urls.items():
        if not audit.get(call_id, "").endswith(suffix):
            raise AssertionError(f"Missing Falco URL evidence for {call_id}")
    if not any(event.get("rule") == "Deny LangChain fixture URL" and
               "coding_agent_deny" in event.get("tags", []) and
               event["output_fields"].get("tool.use_id") == result["denied"]
               for event in url_events):
        raise AssertionError("Falco did not record the deny verdict for the blocked tool")
    for rule_name, tag, url in (
        ("Deny cloud metadata service access via LangChain", "coding_agent_deny",
         "http://169.254.169.254/latest/meta-data/"),
        ("Ask before fetching from IOC hosting domain via LangChain", "coding_agent_ask",
         "https://pastebin.com/raw/abc123"),
    ):
        if not any(event.get("rule") == rule_name and tag in event.get("tags", []) and
                   event.get("output_fields", {}).get("tool.input_url") == url
                   for event in records):
            raise AssertionError(f"Missing shipped-rule evidence: {rule_name}")
    if "private-fixture-query" in json.dumps(records):
        raise AssertionError("The query value reached Falco")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prempti", type=Path, default=REPO.parent / "prempti")
    parser.add_argument("--url-guard", action="store_true", help="Run the URL guardrail test with the released Prempti plugin")
    parser.add_argument("--url-guard-plugin", type=Path, help="Override the released Prempti plugin with this locally built library")
    parser.add_argument("--run-id", default=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid4().hex[:6])
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,35}", args.run_id):
        parser.error("Use a lowercase run ID up to 36 characters")
    adapter = args.prempti.resolve() / "hooks/langchain"
    if not (adapter / "prempti_langchain.py").is_file():
        parser.error("The Prempti checkout must contain hooks/langchain")
    plugin = args.url_guard_plugin.resolve() if args.url_guard_plugin else None
    if plugin and not plugin.is_file():
        parser.error("--url-guard-plugin must point to a Linux libcoding_agent.so")
    rules = args.prempti.resolve() / "rules"
    seen_rules = rules / "seen.yaml"
    default_rules = rules / "default/coding_agents_rules.yaml"
    if plugin and (not seen_rules.is_file() or not default_rules.is_file()):
        parser.error("--url-guard-plugin requires rules/seen.yaml and rules/default/coding_agents_rules.yaml in the Prempti checkout")
    url_guard = args.url_guard or plugin is not None

    out = REPO / ".local" / "prempti-langchain" / "runs" / args.run_id
    evidence = out / "evidence"
    evidence.mkdir(parents=True)
    (evidence / "falco.log").touch()
    CACHE.mkdir(parents=True, exist_ok=True)
    port, _ = ports()
    report = {"run_id": args.run_id, "opensearch_port": port, "status": "RUNNING",
              "started_at": datetime.now(timezone.utc).isoformat(),
              "adapter_sha256": sha256(adapter / "prempti_langchain.py"), "prempti_archive_sha256": PREMPTI_SHA256}
    env = dict(os.environ, LAB_RUN_ID=args.run_id, LAB_PROJECT_ID=f"prempti-langchain-{args.run_id}",
               LAB_EVIDENCE=evidence.as_posix(), LAB_OS_PORT=str(port),
               LAB_PREMPTI_ARCHIVE=(CACHE / PREMPTI).as_posix(), LAB_ADAPTER=adapter.as_posix(),
               LAB_UID=str(os.getuid()) if hasattr(os, "getuid") else "1000",
               LAB_GID=str(os.getgid()) if hasattr(os, "getgid") else "1000")
    compose = ("compose", "-p", f"af-langchain-{args.run_id}", "--profile", "workload", "-f", "compose.yaml")
    if url_guard:
        compose += ("-f", "compose.guardrails.yaml")
        if plugin:
            compose += ("-f", "compose.guardrails-plugin.yaml")
            env["LAB_PREMPTI_PLUGIN"] = plugin.as_posix()
            env["LAB_PREMPTI_RULES"] = rules.as_posix()
    started = False

    def command(*command_args, check=True, timeout=60, log=None):
        if log:
            with (out / log).open("w", encoding="utf-8") as target:
                return subprocess.run(["docker", *command_args], cwd=LAB, env=env, text=True, check=check,
                                      timeout=timeout, stdout=target, stderr=subprocess.STDOUT)
        return subprocess.run(["docker", *command_args], cwd=LAB, env=env, text=True, check=check,
                              timeout=timeout, capture_output=True)

    def docker(*command_args):
        return command(*command_args).stdout.strip()

    try:
        download(PREMPTI, PREMPTI_URL, "sha256", PREMPTI_SHA256)
        if url_guard:
            if plugin:
                expected_plugin = sha256(plugin)
                expected_seen = sha256(seen_rules)
                expected_default = sha256(default_rules)
                report["prempti_plugin_source"] = "local"
            else:
                archive_hashes = prempti_archive_hashes(CACHE / PREMPTI)
                expected_plugin = archive_hashes["plugin"]
                expected_seen = archive_hashes["seen"]
                expected_default = archive_hashes["default"]
                report["prempti_plugin_source"] = "release"
            report["prempti_plugin_sha256"] = expected_plugin
            report["prempti_seen_rules_sha256"] = expected_seen
            report["prempti_default_rules_sha256"] = expected_default
            command(*compose, "build", "workload", timeout=420, log="build.log")
            started = True
            command(*compose, "run", "--rm", "--no-deps", "workload", timeout=115, log="workload.log")
            report["url_guard"] = verify_url_guard(evidence, args.run_id, expected_plugin,
                                                   expected_seen, expected_default)
            report["status"] = "PASS"
            return 0
        pin = release_package_digest(expected=env.get("ALTPROBE_PACKAGE_SHA256", ""))
        env["ALTPROBE_PACKAGE_SHA256"] = pin
        command(*compose, "build", "altprobe", "workload", timeout=420, log="build.log")
        started = True
        command(*compose, "up", "-d", "--no-build", "--wait", "--wait-timeout", "130", "opensearch", "altprobe",
                timeout=150, log="compose-up.log")
        probe = docker(*compose, "ps", "-q", "altprobe")
        report["altprobe_release"] = verify_running_release(probe, pin, run_docker=docker)
        ready = ('for fd in /proc/1/fd/*; do [ "$(readlink "$fd")" = /var/log/falco.jsonl ] && exit 0; done; exit 1')
        for _ in range(25):
            if command(*compose, "exec", "-T", "altprobe", "sh", "-c", ready, check=False).returncode == 0:
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("The packaged collector did not open the Falco log")
        command(*compose, "run", "--rm", "--no-deps", "workload", timeout=115, log="workload.log")
        report["workload"] = json.loads((evidence / "workload.json").read_text(encoding="utf-8"))
        if report["workload"]["adapter_sha256"] != report["adapter_sha256"]:
            raise RuntimeError("LangChain workload used a different Prempti callback")
        if verify_running_release(probe, pin, run_docker=docker) != report["altprobe_release"]:
            raise RuntimeError("Altprobe binary changed during the lab")
        report["events"] = verify(evidence, args.run_id, port)
        report["status"] = "PASS"
    except ReleaseMissingLangChainMapping as error:
        report.update(status="BLOCKED", error=str(error))
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, AssertionError) as error:
        report.update(status="FAIL", error=str(error))
    finally:
        if started:
            for name, operation in (("compose.log", ("logs", "--no-color")), ("cleanup.log", ("down",))):
                try:
                    command(*compose, *operation, check=False, timeout=60, log=name)
                except (OSError, subprocess.SubprocessError) as error:
                    report.setdefault("cleanup_errors", []).append(str(error))
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        (out / "run.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"{report['status']} {out / 'run.json'}")
    return {"PASS": 0, "BLOCKED": 2, "FAIL": 1}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
