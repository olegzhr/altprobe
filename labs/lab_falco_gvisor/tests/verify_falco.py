#!/usr/bin/env python3
"""Verify two real Falco alerts and their matching OpenSearch OCSF findings."""
import argparse
import json
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, ProxyHandler


RULES = {
    "Falco gVisor workload evidence file": ("/tmp/falco-gvisor-workload-", "Warning", 3),
    "Falco gVisor sensitive file read": ("/fixtures/falco-gvisor-sensitive-", "Error", 4),
}


def verify(events, url, run_id, timeout):
    deadline = time.monotonic() + timeout
    opener = build_opener(ProxyHandler({}))
    index = f"ocsf-1.8.0-2004-*-falco-{run_id}-*"
    while True:
        sources = {}
        for line in events.read_text(encoding="utf-8").splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue  # The writer may still be completing the last line.
            rule = event.get("rule")
            if rule not in RULES:
                continue
            prefix, priority, _ = RULES[rule]
            fields = event.get("output_fields", {})
            path = prefix + run_id + ".txt"
            if (fields.get("fd.name") == path and fields.get("proc.name", "").startswith("python")
                    and event.get("source") == "syscall" and event.get("priority") == priority):
                sources[rule] = event

        matches = {}
        try:
            with opener.open(f"{url.rstrip('/')}/{index}/_search?size=64", timeout=4) as response:
                hits = json.load(response)["hits"]["hits"]
        except HTTPError as error:
            if error.code != 404:
                raise
            hits = []
        except (URLError, TimeoutError):
            hits = []
        for hit in hits:
            doc = hit["_source"]
            rule = doc.get("finding_info", {}).get("title")
            if rule not in sources:
                continue
            _, _, severity = RULES[rule]
            unmapped = doc.get("unmapped", {})
            original = unmapped.get("falco", {})
            if (doc.get("class_uid") == 2004 and doc.get("type_uid") == 200401
                    and doc.get("severity_id") == severity
                    and doc.get("metadata", {}).get("log_name") == "falco_alertflex"
                    and doc.get("agent") == {"id": "42", "name": "falco-lab-workload"}
                    and unmapped.get("source_event_type") == "falco"
                    and doc.get("process", {}).get("name") == sources[rule]["output_fields"]["proc.name"]
                    and original.get("output_fields") == sources[rule]["output_fields"]):
                matches[rule] = {
                    "path": original["output_fields"]["fd.name"],
                    "process": doc.get("process", {}).get("name"),
                    "severity_id": severity,
                    "index": hit["_index"],
                    "document_id": hit["_id"],
                }
        if matches.keys() == RULES.keys():
            return matches
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Falco rules seen: {list(sources)}. Verified OCSF rules: {list(matches)}")
        time.sleep(0.5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--url", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    print(json.dumps(verify(args.events, args.url, args.run_id, args.timeout), indent=2))
