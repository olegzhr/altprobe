#!/usr/bin/env python3
"""Guard the single OCSF 1.8 OpenSearch asset variant.

There is no legacy/dual layout: TLS and flows share 4001 (split by
unmapped.source_event_type), DNS is 4003, HTTP is 4002 and alerts are 2004.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OS_ROOTS = [ROOT / "connectors/opensearch"] + sorted((ROOT / "labs").glob("*/opensearch"))
FORBIDDEN = [
    "ocsf-1.8.0-4007-tls_activity",
    "ocsf-1.8.0-4001-dns_activity",
    "ocsf-1.8.0-4005-network_activity",
    "dns_query.",
    "dns_answers",
    "connection_info.bytes",
    "connection_info.packets",
    "tls.issuer\"",
    "tls.subject\"",
]


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    # One OCSF asset root per gateway lab plus the shared connectors copy.
    # The Higress, Traefik and AgentGateway labs were removed with their
    # connectors.
    assert len(OS_ROOTS) >= 8, OS_ROOTS
    for root in OS_ROOTS:
        patterns = root / "dashboards/index_patterns"
        assert (patterns / "ocsf-4001-network-activity.json").exists(), root
        assert (patterns / "ocsf-4003-dns-activity.json").exists(), root
        assert not (patterns / "ocsf-4005-network-activity.json").exists(), root
        assert not (patterns / "ocsf-4007-tls-activity.json").exists(), root

        dns = load(root / "templates/ocsf_dns_activity_template.json")
        assert dns["index_patterns"] == ["ocsf-1.8.0-4003-dns_activity*"], root
        props = dns["template"]["mappings"]["properties"]
        assert "query" in props and "answers" in props, root
        assert "dns_query" not in props and "dns_answers" not in props, root

        net = load(root / "templates/ocsf_network_activity_template.json")
        assert net["index_patterns"] == ["ocsf-1.8.0-4001-network_activity*"], root
        nprops = net["template"]["mappings"]["properties"]
        assert "traffic" in nprops and "tls" in nprops, root
        assert "bytes" not in nprops["connection_info"]["properties"], root
        assert "packets" not in nprops["connection_info"]["properties"], root
        assert not (root / "templates/ocsf_tls_activity_template.json").exists(), root

        http = load(root / "templates/ocsf_http_activity_template.json")
        assert http["index_patterns"] == ["ocsf-1.8.0-4002-http_activity*"], root
        hprops = http["template"]["mappings"]["properties"]
        assert hprops["http_request"]["properties"]["url"]["type"] == "keyword", root
        assert hprops["message"]["type"] == "object", root
        fallback_path = root / "templates/ocsf_1_8_time.json"
        if fallback_path.exists():
            fallback = load(fallback_path)
            assert fallback["index_patterns"] == ["ocsf-1.8.0-*"], root
            for path in (root / "templates").glob("ocsf_*_template.json"):
                assert fallback["priority"] < load(path)["priority"], path

        setup = (root / "setup_templates.sh").read_text(encoding="utf-8")
        assert "ocsf-1.8.0-4003-dns_activity-000001" in setup, root
        assert "4001-dns_activity" not in setup, root
        assert "4005-network_activity" not in setup, root
        assert "4007-tls_activity" not in setup, root

        for path in root.rglob("*.json"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            for needle in FORBIDDEN:
                assert needle not in text, f"{path.relative_to(ROOT)}: {needle}"

        dns_vis = root / "dashboards/saved_objects/visualization__ocsf-dns-activity-top-queried-hostnames.json"
        if dns_vis.exists():
            text = dns_vis.read_text(encoding="utf-8")
            assert "query.hostname" in text and "dns_query.hostname" not in text, dns_vis

    sample = ROOT / "connectors/opensearch/dashboards/saved_objects/visualization__ocsf-tls-activity-top-sni-names.json"
    text = sample.read_text(encoding="utf-8")
    assert "unmapped.source_event_type" in text and "tls" in text, sample
    flow = ROOT / "connectors/opensearch/dashboards/saved_objects/visualization__ocsf-network-flows-bytes-over-time.json"
    flow_text = flow.read_text(encoding="utf-8")
    assert "unmapped.source_event_type" in flow_text and "flow" in flow_text, flow
    assert "traffic.bytes" in flow_text and "connection_info.bytes" not in flow_text, flow

    print(f"PASS OCSF assets: single variant across {len(OS_ROOTS)} OpenSearch roots")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
