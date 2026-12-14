"""Assert Docker Sandboxes audit records become the expected OCSF documents.

The lab stages fixtures as finalized ``audit-*.jsonl`` files, so this module
only reads OpenSearch. It never writes documents and never talks to Docker.
"""
import json
import time
from urllib.error import URLError
from urllib.request import Request, urlopen

EXPECTED = {
    "net-deny": 4001,
    "http-deny": 4002,
    "session-start": 6002,
    "tool-allow": 6003,
    "policy-sync": 5019,
    "pii-detection": 2004,
    "fs-deny": 0,
    "score-report": 0,
}


def _request(url, body=None, timeout=5):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = Request(url, data=data, headers={"content-type": "application/json"})
    with urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def documents(os_url, run_id, timeout=60):
    """Return every OCSF document of this run keyed by audit event ID suffix."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = _request(os_url.rstrip("/") + "/ocsf-*/_search", {
                "size": 500,
                "query": {"match_all": {}},
            })
        except (URLError, OSError, ValueError):
            time.sleep(1)
            continue
        found = {}
        for hit in result.get("hits", {}).get("hits", []):
            source = hit["_source"]
            uid = str(source.get("metadata", {}).get("uid", ""))
            if uid.startswith(run_id + "-"):
                found.setdefault(uid[len(run_id) + 1:], (hit["_index"], source))
        return found
    raise AssertionError("OpenSearch did not answer the OCSF query")


def wait_for(os_url, run_id, suffixes, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = documents(os_url, run_id)
        if all(suffix in found for suffix in suffixes):
            return found
        time.sleep(1)
    raise AssertionError(f"OCSF documents never appeared: {sorted(suffixes)}")


def assert_absent(os_url, run_id, suffixes, window=5):
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        found = documents(os_url, run_id, timeout=5)
        leaked = sorted(set(suffixes) & set(found))
        if leaked:
            raise AssertionError(f"Unfinalized records were ingested: {leaked}")
        time.sleep(0.5)


def _unmapped(source):
    return source.get("unmapped", {}).get("docker_sandboxes", {})


def verify(os_url, run_id):
    """Stage-specific assertions; the caller controls when each file appears."""
    stage_a = wait_for(os_url, run_id, ["net-deny", "http-deny"])
    net_index, net = stage_a["net-deny"]
    http_index, http = stage_a["http-deny"]

    assert "-4001-network_activity" in net_index, net_index
    assert net["class_uid"] == 4001 and net["category_uid"] == 4
    assert net["metadata"]["product"]["name"] == "Docker Sandboxes"
    assert net["metadata"]["product"]["vendor_name"] == "Docker"
    assert net["dst_endpoint"] == {"hostname": "example.invalid", "port": 443}
    assert net["device"]["hostname"] == "lab-host"
    assert net["src_endpoint"]["uid"] == "sandbox-lab-a"
    # An audit-mode deny is a recorded evaluation, not a blocked request.
    assert net["status_id"] == 0
    assert _unmapped(net)["decision"] == "AUDIT_DECISION_DENY"
    assert _unmapped(net)["enforcement_mode"] == "audit"
    assert "policy_blocked" not in _unmapped(net)
    assert net["severity_id"] == 1

    assert "-4002-http_activity" in http_index, http_index
    assert http["class_uid"] == 4002 and http["activity_id"] == 6
    assert http["status_id"] == 2
    assert http["dst_endpoint"] == {"ip": "2001:db8::1", "port": 8080}
    assert http["http_request"]["url"] == "/v1/items"
    assert _unmapped(http)["policy_denial_code"] == "POLICY_DENIAL_CODE_DEFAULT_DENY"

    stage_b = wait_for(os_url, run_id, [key for key in EXPECTED if key not in ("net-deny", "http-deny")])
    for suffix, class_uid in EXPECTED.items():
        index, source = stage_b[suffix]
        assert source["class_uid"] == class_uid, (suffix, source["class_uid"])
        assert f"-{class_uid}-" in index, (suffix, index)

    session = stage_b["session-start"][1]
    assert session["app"]["name"] == "Docker Sandboxes"
    assert _unmapped(session)["session_event_type"] == "start"

    tool = stage_b["tool-allow"][1]
    assert tool["api"]["operation"] == "tool_invocation"
    assert tool["api"]["service"]["name"] == "Docker Sandboxes MCP"

    finding = stage_b["pii-detection"][1]
    assert finding["finding_info"]["title"] == "Docker Sandboxes data detection"

    every = {**stage_a, **stage_b}
    serialized = json.dumps([source for _, source in every.values()])
    for secret in ("lab.user", "lab.user@example.invalid"):
        assert secret not in serialized, "account identifiers must not reach OCSF"
    assert "discard=secret" not in serialized, "query strings must not reach OCSF"
    return {
        "documents": len(every),
        "classes": {suffix: every[suffix][1]["class_uid"] for suffix in sorted(every)},
        "status": {"network_audit_deny": net["status_id"], "http_enforce_deny": http["status_id"]},
    }


def real_documents(os_url, event_ids, timeout=90):
    """Return the OCSF documents produced for the given real audit event IDs."""
    wanted = set(event_ids)
    found = {}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = _request(os_url.rstrip("/") + "/ocsf-*/_search", {"size": 500, "query": {"match_all": {}}})
        except (URLError, OSError, ValueError):
            time.sleep(1)
            continue
        for hit in result.get("hits", {}).get("hits", []):
            source = hit["_source"]
            uid = str(source.get("metadata", {}).get("uid", ""))
            if uid in wanted:
                found[uid] = (hit["_index"], source)
        if len(found) == len(wanted):
            return found
        time.sleep(1)
    return found


def verify_real(os_url, run_dir, blocked_host=None):
    """Assertions for records collected from a live Docker Sandboxes sandbox."""
    ids = []
    for path in sorted(run_dir.glob("audit/audit-*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("audit_event_id"):
                ids.append(record["audit_event_id"])
    assert ids, "The staged audit files carry no event IDs"

    docs = real_documents(os_url, ids, timeout=120)
    assert docs, f"No OCSF documents for {len(ids)} real audit events"
    missing = sorted(set(ids) - set(docs))
    assert not missing, f"{len(missing)} audit events produced no OCSF document: {missing[:5]}"
    classes = sorted({source["class_uid"] for _, source in docs.values()})
    allowed = {0, 2004, 4001, 4002, 5019, 6002, 6003}
    assert set(classes) <= allowed, f"Unexpected OCSF classes: {classes}"

    for index, source in docs.values():
        assert source["metadata"]["product"]["name"] == "Docker Sandboxes"
        assert source["metadata"]["product"]["vendor_name"] == "Docker"
        assert source["class_uid"] == int(str(index).split("-")[2]), (index, source["class_uid"])

    serialized = json.dumps([source for _, source in docs.values()])
    assert "@" not in serialized, "account e-mail reached OCSF"
    assert "user_email" not in serialized and "username" not in serialized

    if blocked_host:
        hosts = set()
        enforced_denial = False
        for _, source in docs.values():
            endpoint = source.get("dst_endpoint") or {}
            hosts.update(str(value) for key, value in endpoint.items() if key in ("hostname", "ip"))
            request = source.get("http_request") or {}
            hosts.update(str(value) for key, value in request.items() if key in ("url", "host"))
            details = _unmapped(source)
            if (endpoint.get("hostname") == blocked_host and details.get("action_type") == "network_egress"
                    and details.get("decision") == "AUDIT_DECISION_DENY"):
                assert source["status_id"] == 2 and details.get("policy_blocked") is True
                enforced_denial = True
        network = {source["class_uid"] for _, source in docs.values()}
        assert 4001 in network or 4002 in network, "No network or HTTP evaluation was converted"
        assert any(blocked_host in host for host in hosts), (blocked_host, sorted(hosts))
        assert enforced_denial, f"No enforced network denial was recorded for {blocked_host}"

    return {"documents": len(docs), "audit_events": len(ids), "classes": classes}
