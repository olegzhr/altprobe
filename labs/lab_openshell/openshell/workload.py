#!/usr/bin/env python3
"""Native OpenShell workload: one allowed APISIX call, one blocked egress.

The OpenShell supervisor emits OCSF. This workload reports the request outcomes.
"""
from __future__ import annotations

import json
import os
import urllib.request

ALLOWED_URL = os.getenv(
    "MODEL_URL", "http://apisix:9080/test-api/v1/chat/completions")
DENIED_URL = os.getenv("DENIED_URL", "https://blocked.example/")


def call(url: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return {"url": url, "ok": True, "status": response.status}
    except Exception as error:  # noqa: BLE001 - the failure is the evidence
        return {
            "url": url,
            "ok": False,
            "error": type(error).__name__,
            "detail": str(error)[:240],
        }


def main() -> None:
    result = {
        "allowed": call(ALLOWED_URL, {
            "model": "lab",
            "messages": [{"role": "user", "content": "OpenShell lab"}],
        }),
        "denied": call(DENIED_URL),
    }
    print(json.dumps(result), flush=True)
    if not result["allowed"]["ok"] or result["denied"]["ok"]:
        raise SystemExit("unexpected egress results")


if __name__ == "__main__":
    main()
