"""Verify OpenShell OCSF in OpenSearch.

Two modes:
  native    - checks a recorded sandbox run for 4001 decisions, APISIX and
              OpenShell in the same 4002 index, and normalized 5019 revisions.
  simulator - hand-built pipeline fixture; requires unmapped.synthetic=true and
              never claims native telemetry or policy enforcement.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

OS = os.getenv("OS_URL", "http://127.0.0.1:19200").rstrip("/")
LAB = Path(__file__).resolve().parents[1]
report: dict = {}


def check(name: str, detail: dict | None = None) -> None:
    report["checks"].append({"name": name, "result": True, "detail": detail or {}})
    print(name + ": PASS", flush=True)


def wait_os() -> None:
    deadline = time.time() + 180
    while time.time() < deadline:
        try:
            if requests.get(OS + "/_cluster/health", timeout=5).status_code == 200:
                return
        except Exception:
            pass
        time.sleep(4)
    raise SystemExit("OpenSearch did not become ready")


def fetch(since_ms: int, index: str = "ocsf-*", filters: tuple = ()) -> list[dict]:
    window = {"range": {"time": {"gte": since_ms, "lte": int(time.time() * 1000) + 60_000}}}
    body = {
        "size": 500,
        "sort": [{"time": {"order": "desc"}}],
        "query": {"bool": {"filter": [window, *filters]}},
    }
    response = requests.post(f"{OS}/{index}/_search", json=body, timeout=30)
    if response.status_code == 404:
        return []
    response.raise_for_status()
    return response.json().get("hits", {}).get("hits", [])


def synthetic(doc: dict) -> bool:
    return (doc.get("unmapped") or {}).get("synthetic") is True


def has_action(docs: list[dict], action_id: int, cls: int = 4001) -> bool:
    return any(int(doc.get("class_uid") or 0) == cls and int(doc.get("action_id") or 0) == action_id
               for doc in docs)


def verify_simulator(docs: list[dict]) -> None:
    fixture = [doc for doc in docs if synthetic(doc)]
    assert fixture, "no synthetic OpenShell fixture records in the run window"
    assert has_action(fixture, 1) and has_action(fixture, 2), "fixture allowed/denied network actions missing"
    assert any(int(doc.get("class_uid") or 0) == 2004 for doc in fixture), "fixture detection finding missing"
    assert all(str((doc.get("metadata") or {}).get("uid", "")).startswith("seed-")
               for doc in fixture), "fixture metadata.uid must stay seed-*"
    check("synthetic OpenShell fixture records are present", {"records": len(fixture)})
    check("fixture allowed and denied network actions are visible")
    check("fixture detection finding is visible")


def verify_native(receipt: dict) -> None:
    # A simulator run may coexist in the same 30-minute window; it is
    # identified by its product identity and marker, not by absence of all
    # synthetic documents.
    sandbox = receipt["sandbox_uid"]
    sandbox_filter = {"bool": {"should": [
        {"term": {"device.container.uid.keyword": sandbox}},
        {"term": {"device.container.uid": sandbox}},
    ], "minimum_should_match": 1}}
    hits = fetch(receipt["since_ms"], filters=(sandbox_filter,))
    native = [
        hit for hit in hits
        if (hit["_source"].get("device", {}).get("container", {}).get("uid") == sandbox
            and not synthetic(hit["_source"]))
    ]
    docs = [hit["_source"] for hit in native]
    assert native, "no native OpenShell OCSF records in the run window"

    network = [doc for doc in docs if int(doc.get("class_uid") or 0) == 4001]
    allowed = [doc for doc in network if int(doc.get("action_id") or 0) == 1]
    denied = [doc for doc in network if int(doc.get("action_id") or 0) == 2]
    assert allowed, "no allowed native 4001 network event; the APISIX policy was not applied"
    assert denied, "no denied native 4001 network event; the blocked egress scenario did not run"

    reason = str((denied[0].get("status_detail") or ""))
    assert reason in {"transparent_tcp_policy_denied", "policy_dns_ineligible"}, \
        f"unexpected deny reason: {reason!r}"

    for doc in network:
        uid = str((doc.get("metadata") or {}).get("uid", ""))
        assert uid and not uid.startswith("seed-"), "native metadata.uid is missing or synthetic"
        container = ((doc.get("device") or {}).get("container") or {}).get("uid")
        assert container, "native event has no device.container.uid"
        assert (doc.get("class_name") or "") == "Network Activity", "native 4001 class_name mismatch"

    http = [
        hit for hit in native
        if hit["_source"].get("class_uid") == 4002
        and "/test-api/v1/chat/completions" in str(
            (hit["_source"].get("http_request") or {}).get("url", ""))
    ]
    assert http, "no native 4002 for the APISIX workload"
    assert all(isinstance(hit["_source"]["http_request"]["url"], str) for hit in http), \
        "4002 URL must be a string"
    assert any(isinstance((hit["_source"].get("unmapped") or {}).get("openshell_url"), dict)
               for hit in http), \
        "4002 must preserve the native URL object"
    proxy = fetch(receipt["since_ms"], "ocsf-1.8.0-4002-http_activity*",
                  ({"term": {"http_request.url": receipt["request_uri"]}},))
    http_indices = {hit["_index"] for hit in http}
    listener = {"ip": receipt["proxy_listener_ip"], "port": 9080}
    assert any(hit["_index"] in http_indices
               and hit["_source"].get("dst_endpoint") == listener for hit in proxy), \
        "no APISIX 4002 with the listener address in the same index as the sandbox HTTP record"
    revisions = [
        doc for doc in docs if doc.get("class_uid") == 5019
        and any(isinstance((doc.get("unmapped") or {}).get(key), str)
                for key in ("old_config_revision_uid", "new_config_revision_uid"))
    ]
    assert revisions, "no native 5019 with a normalized configuration revision"

    check("native 4001 records are present", {"records": len(network)})
    check("native allowed APISIX request is visible", {"records": len(allowed)})
    check("native denied egress is visible", {"reason": reason, "records": len(denied)})
    check("native metadata has real UUID/container identity, no seed-*")
    check("native 4002 preserves the original HTTP URL", {"records": len(http)})
    check("APISIX 4002 shares the HTTP index and reports its listener")
    check("native 5019 configuration revisions are strings", {"records": len(revisions)})


def verify_vm(receipt: dict) -> None:
    host = receipt.get("host_kernel")
    guest = receipt.get("guest_kernel")
    assert host and guest and host != guest, (
        f"sandbox kernel {guest!r} matches host kernel {host!r}; "
        "the native run did not use a separate microVM kernel")
    check("sandbox runs a separate guest kernel", {"host": host, "guest": guest})


def verify_binary(receipt: dict) -> None:
    actual, _ = subprocess.check_output(
        ["docker", "exec", receipt["altprobe_container"], "sha256sum", "/usr/local/bin/altprobe"],
        text=True,
    ).split(maxsplit=1)
    assert actual == receipt["altprobe_sha256"], "Altprobe binary changed since the sandbox run"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["native", "simulator"], default="native")
    parser.add_argument("--minutes", type=int, default=30)
    parser.add_argument("--receipt", type=Path, default=Path(
        os.getenv("OPENSHELL_RUN_RECEIPT", str(LAB / ".local/native-run.json"))))
    parser.add_argument("--wait", type=int, default=60)
    args = parser.parse_args()

    suffix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    result_dir = LAB / "results" / f"openshell-{args.mode}-{suffix}"
    result_dir.mkdir(parents=True, exist_ok=True)
    report.clear()
    report.update({"mode": args.mode, "run": result_dir.name, "checks": []})

    wait_os()
    since_ms = int(time.time() * 1000) - args.minutes * 60 * 1000
    receipt = None
    if args.mode == "native":
        assert args.receipt.is_file(), "native run receipt missing; run openshell/run_agent.sh first"
        receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
        assert since_ms <= receipt["since_ms"] <= int(time.time() * 1000), "native run receipt is stale"
        verify_binary(receipt)
        report.update(receipt)

    deadline = time.monotonic() + args.wait
    while True:
        report["checks"].clear()
        try:
            if receipt:
                verify_native(receipt)
            else:
                verify_simulator([hit["_source"] for hit in fetch(since_ms)])
            break
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)
    if receipt:
        verify_vm(receipt)
        verify_binary(receipt)

    report["status"] = "PASS"
    (result_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"status=PASS mode={args.mode} checks={len(report['checks'])}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as error:
        print(f"status=FAIL {error}", flush=True)
        raise SystemExit(1)
