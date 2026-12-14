"""Check scoped Suricata EVE evidence for the sandbox egress attempts."""

from datetime import datetime
import json


FIXTURE_SOURCE_IP = "192.0.2.10"
FIXTURE_ATTEMPTS = [
    {"started_at": "2026-12-13T06:59:59Z", "finished_at": "2026-12-13T07:00:00Z"},
    {"started_at": "2026-12-13T07:00:00Z", "finished_at": "2026-12-13T07:00:01Z"},
]


def timestamp(value):
    if not isinstance(value, str):
        return None
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    elif len(value) >= 5 and value[-5] in "+-" and value[-4:].isdigit():
        value = value[:-2] + ":" + value[-2:]
    try:
        result = datetime.fromisoformat(value)
    except ValueError:
        return None
    return result if result.utcoffset() is not None else None


def hostname(value):
    return value.rstrip(".").lower() if isinstance(value, str) else ""


def dns_names(record):
    dns = record.get("dns", {})
    if not isinstance(dns, dict):
        return set()
    names = {hostname(dns.get(key)) for key in ("rrname", "query_name")}
    queries = dns.get("queries")
    if isinstance(queries, list):
        names.update(hostname(query.get("rrname")) for query in queries if isinstance(query, dict))
    return names - {""}


def verify_suricata(eve, allowed_host, blocked_host, source_ip, attempts):
    """Require an allowed TLS flow and check DNS/SNI for the denied host."""
    denied_start = timestamp(attempts[0]["started_at"])
    allowed_start = timestamp(attempts[1]["started_at"])
    allowed_end = timestamp(attempts[1]["finished_at"])
    if not all((denied_start, allowed_start, allowed_end)) or not denied_start <= allowed_start < allowed_end:
        raise ValueError("Missing or invalid egress attempt timestamps")

    allowed_host = hostname(allowed_host)
    blocked_host = hostname(blocked_host)
    dns, sni = set(), set()
    allowed_tls_flows, outbound_flows = set(), set()
    records = 0
    with eve.open(encoding="utf-8") as capture:
        for line in capture:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if not isinstance(record, dict) or record.get("src_ip") != source_ip:
                continue
            kind = record.get("event_type")
            flow = record.get("flow")
            observed = timestamp(flow.get("start")) if kind == "flow" and isinstance(flow, dict) else None
            observed = observed or timestamp(record.get("timestamp"))
            if observed is None or not denied_start <= observed <= allowed_end:
                continue
            records += 1
            flow_id = record.get("flow_id")
            valid_flow = type(flow_id) is int and flow_id > 0
            if kind == "dns":
                dns.update(dns_names(record))
            elif kind == "tls" and isinstance(record.get("tls"), dict):
                name = hostname(record["tls"].get("sni"))
                if name:
                    sni.add(name)
                if name == allowed_host and allowed_start <= observed and valid_flow:
                    allowed_tls_flows.add(flow_id)
            elif kind == "flow" and isinstance(flow, dict) and valid_flow and allowed_start <= observed:
                packets = flow.get("pkts_toserver")
                if type(packets) is int and packets > 0:
                    outbound_flows.add(flow_id)

    if blocked_host in dns | sni:
        raise AssertionError(f"Denied host appeared in DNS/TLS from the sandbox egress: {blocked_host}")
    joined = allowed_tls_flows & outbound_flows
    if not joined:
        raise AssertionError(f"No outbound EVE flow matched the allowed TLS SNI during the attempt: {allowed_host}")
    return {"records": records, "dns": sorted(dns), "sni": sorted(sni), "flows": len(joined),
            "allowed_flow_ids": sorted(joined), "allowed_seen": True, "denied_seen": False}
