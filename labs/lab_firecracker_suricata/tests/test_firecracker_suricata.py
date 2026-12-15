#!/usr/bin/env python3
"""End-to-end checks for the Firecracker microVM network-egress lab.

The microVM is the only traffic source. The shared Suricata OCSF assertions
from lab_suricata verify DNS, TLS SNI, HTTP, flows and the IDS alert; this test
adds the Firecracker-specific attribution checks: the guest runs on the
per-VM TAP, exits cleanly, and its OCSF events carry consumer 43 and source
address 172.29.0.50.
"""
from __future__ import annotations
import json
import os
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB.parent))
from lab_support import docker, load_run

# Reuse the OCSF checks rather than duplicating the Suricata pipeline contract.
sys.path.insert(0, str(LAB.parent / "lab_suricata" / "tests"))
import test_suricata as checks

OS_URL = os.getenv("OS_URL", "http://127.0.0.1:19201").rstrip("/")
WAIT_SECONDS = int(os.getenv("FIRECRACKER_WAIT", "240"))
EXPECTED_SRC = os.getenv("FIRECRACKER_GUEST_IP", "172.29.0.50")
CONSUMER_ID = os.getenv("FIRECRACKER_CONSUMER_ID", "43")


def wait_for_firecracker_exit(run: dict, timeout: float = 90) -> dict:
    container = run["services"]["firecracker"]["container"]
    deadline = time.monotonic() + timeout
    while True:
        info = json.loads(docker("inspect", container))[0]
        state = info["State"]
        if state["Status"] == "exited":
            assert state["ExitCode"] == 0, (
                f"Firecracker container exited with {state['ExitCode']}; "
                "inspect the container log for the guest traffic failure"
            )
            return state
        if state["Status"] == "dead":
            raise AssertionError(f"Firecracker container is dead: {state}")
        if time.monotonic() >= deadline:
            raise AssertionError("timed out waiting for the Firecracker microVM to finish")
        time.sleep(2)


def assert_vm_identity(label: str, event: dict) -> None:
    agent = event.get("agent") or {}
    source = event.get("src_endpoint") or {}
    assert agent.get("id") == CONSUMER_ID, f"{label}: unexpected OCSF agent {agent!r}"
    assert source.get("ip") == EXPECTED_SRC, f"{label}: unexpected source {source!r}"


def main() -> int:
    checks.OS_URL = OS_URL
    checks.WAIT_SECONDS = WAIT_SECONDS
    checks.DOMAIN = "api.anthropic.com"
    checks.NON_LLM_DOMAIN = "example.org"

    run = load_run(LAB)
    checks.RUN = run
    state = wait_for_firecracker_exit(run)
    checks.wait_for(
        lambda: checks.request("/_cluster/health").get("status") in {"green", "yellow"},
        "OpenSearch health",
    )

    tls = checks.test_tls()
    dns = checks.test_dns()
    flow = checks.test_flow()
    checks.test_http()
    alert = checks.test_alert()
    checks.test_no_tls_as_ssh()

    assert_vm_identity("TLS", tls["llm"])
    assert_vm_identity("TLS example.org", tls["non_llm"])
    assert_vm_identity("DNS", dns["marker"])
    assert_vm_identity("flow", flow)
    assert_vm_identity("IDS alert", alert)

    load_run(LAB)
    print("PASS: Firecracker microVM exited cleanly with code", state["ExitCode"])
    print("PASS: per-VM TAP fc-tap0 generated traffic from", EXPECTED_SRC)
    print("PASS: OCSF events carry consumer", CONSUMER_ID)
    print("PASS: shared Suricata OCSF checks passed (TLS, DNS, flow, HTTP, IDS)")
    print("status=PASS checks=6")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as error:
        print("status=FAIL", error, file=sys.stderr)
        raise SystemExit(1)
