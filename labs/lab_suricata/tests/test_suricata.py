#!/usr/bin/env python3
"""End-to-end checks for the Suricata lab.

A traffic container creates LLM-like DNS, TLS and HTTP traffic; Suricata writes
eve.json; the shared shipper forwards tls, dns, flow, http and alert records to
Redis; Altprobe writes OCSF 4003 (DNS), 4001 (Network/TLS/flows), 4002 (HTTP)
and 2004 (IDS alerts).

The test verifies the current run in OpenSearch:
* TLS SNI and IP flows are separate 4001 records (unmapped.source_event_type);
* DNS uses 4003 with query.hostname;
* the run's HTTP GET reaches 4002;
* an IDS alert (SID 1000105, MCP tools/call) reaches 2004;
* TLS is never stored as OCSF 4007 SSH Activity.
"""
from __future__ import annotations
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB.parent))
from lab_support import fresh, load_run, query

RUN = None

OS_URL = os.getenv("OS_URL", "http://127.0.0.1:19200").rstrip("/")
WAIT_SECONDS = int(os.getenv("SURICATA_WAIT", "240"))
DOMAIN = os.getenv("SURICATA_DOMAIN", "api.anthropic.com")
NON_LLM_DOMAIN = os.getenv("SURICATA_NON_LLM_DOMAIN", "example.org")


def request(path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        OS_URL + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.load(response)


def search(index: str, size: int = 500) -> list[dict]:
    payload = {"size": size, "sort": [{"time": {"order": "desc"}}], "query": query(RUN)}
    try:
        result = request("/" + index + "/_search", payload)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return []
        raise
    return [hit["_source"] for hit in result.get("hits", {}).get("hits", []) if fresh(RUN, hit["_source"])]


def wait_for(predicate, description: str):
    deadline = time.monotonic() + WAIT_SECONDS
    last: object = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
        except (urllib.error.URLError, TimeoutError) as exc:
            last = exc
        if last:
            return last
        time.sleep(3)
    raise AssertionError(f"timed out waiting for {description}; last={last!r}")


def text(value) -> str:
    return value if isinstance(value, str) else ""


def test_tls() -> dict:
    def tls_event(domain):
        for item in search("ocsf-1.8.0-4001-network_activity*"):
            if text((item.get("unmapped") or {}).get("source_event_type")) != "tls":
                continue
            if text((item.get("tls") or {}).get("sni")) == domain:
                return item
        return None

    llm = wait_for(lambda: tls_event(DOMAIN), "Suricata TLS SNI " + DOMAIN)
    assert (llm.get("tls") or {}).get("sni") == DOMAIN
    non_llm = wait_for(lambda: tls_event(NON_LLM_DOMAIN), "Suricata TLS SNI " + NON_LLM_DOMAIN)
    assert (non_llm.get("tls") or {}).get("sni") == NON_LLM_DOMAIN
    return {"llm": llm, "non_llm": non_llm}


def test_dns() -> dict:
    run_name = f"run-{RUN['run_id']}.{DOMAIN}"

    def dns_event(name):
        for item in search("ocsf-1.8.0-4003-dns_activity*"):
            if text((item.get("query") or {}).get("hostname")).rstrip(".").lower() == name.rstrip(".").lower():
                return item
        return None

    marker = wait_for(lambda: dns_event(run_name), f"Suricata DNS query {run_name}")
    assert text((marker.get("query") or {}).get("hostname")).rstrip(".").lower() == run_name.rstrip(".").lower()
    other = wait_for(lambda: dns_event(NON_LLM_DOMAIN), "Suricata DNS query " + NON_LLM_DOMAIN)
    assert text((other.get("query") or {}).get("hostname")).rstrip(".").lower() == NON_LLM_DOMAIN.lower()
    return {"marker": marker, "other": other}


def test_flow() -> dict:
    def flow_event():
        for item in search("ocsf-1.8.0-4001-network_activity*"):
            if text((item.get("unmapped") or {}).get("source_event_type")) != "flow":
                continue
            info = item.get("traffic") or {}
            if int(info.get("bytes") or 0) > 0 and int(info.get("packets") or 0) > 0:
                return item
        return None

    flow = wait_for(flow_event, "Suricata flow record")
    info = flow.get("traffic") or {}
    assert int(info.get("bytes") or 0) > 0
    assert int(info.get("packets") or 0) > 0
    assert (flow.get("connection_info") or {}).get("direction_id") == 0
    return flow


def test_alert() -> dict:
    def alert_event():
        for item in search("ocsf-1.8.0-2004-detection_finding*"):
            finding = item.get("finding_info") or {}
            if text(finding.get("uid")) == "1000105":
                return item
        return None

    alert = wait_for(alert_event, "Suricata alert SID 1000105")
    assert text((alert.get("unmapped") or {}).get("source_event_type")) == "alert"
    assert "MCP_TOOLS_CALL" in text((alert.get("finding_info") or {}).get("title"))
    assert int(alert.get("class_uid") or 0) == 2004
    assert alert.get("action_id") == 3
    return alert


def test_http() -> None:
    def http_event():
        for item in search("ocsf-1.8.0-4002-http_activity*"):
            request = item.get("http_request") or {}
            if ((item.get("unmapped") or {}).get("source_event_type") == "http"
                    and request.get("http_method") == "GET" and request.get("url") == "/health"):
                return item
        return None

    event = wait_for(http_event, "Suricata HTTP GET /health")
    assert event.get("activity_id") == 3


def test_no_tls_as_ssh() -> None:
    # The old converter wrote TLS into the 4007 SSH class. Nothing in this run
    # may produce an SSH Activity document.
    assert search("ocsf-1.8.0-4007-ssh_activity*") == [], "TLS must not be stored as OCSF 4007"


def main() -> int:
    global RUN
    RUN = load_run(LAB)
    wait_for(lambda: request("/_cluster/health").get("status") in {"green", "yellow"},
             "OpenSearch health")
    tls = test_tls()
    dns = test_dns()
    flow = test_flow()
    test_http()
    alert = test_alert()
    test_no_tls_as_ssh()
    load_run(LAB)
    print("PASS: TLS SNI", DOMAIN, "and", NON_LLM_DOMAIN, "in OCSF 4001")
    print("PASS: DNS", "run-<run>.api.anthropic.com", "and", NON_LLM_DOMAIN, "in OCSF 4003")
    print("PASS: OCSF 4001 flow record, bytes:", (flow.get("traffic") or {}).get("bytes"))
    print("PASS: Suricata HTTP GET /health in OCSF 4002")
    print("PASS: IDS alert", (alert.get("finding_info") or {}).get("uid"), "in OCSF 2004")
    print("PASS: no TLS documents in OCSF 4007 (SSH)")
    print("status=PASS checks=6")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as error:
        print("status=FAIL", error, file=sys.stderr)
        raise SystemExit(1)
