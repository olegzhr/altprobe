# lab_suricata: real Suricata → shipper → Redis → Altprobe

Self-contained Suricata lab. A small traffic generator makes LLM-like DNS,
TLS and HTTP requests against local DNS/TLS/HTTP endpoints; real Suricata
records `dns`, `tls`, `http`, `flow` and `alert` events in `eve.json`. The
shared `connectors/shipper_altprobe` forwards those events to the Redis list
`log_suri`, and Altprobe writes:

- `ocsf-1.8.0-4003-dns_activity*` — DNS queries and answers (`query.hostname`);
- `ocsf-1.8.0-4001-network_activity*` — TLS (`tls.sni`) and flows
  (`traffic.bytes`), distinguished by `unmapped.source_event_type`;
- `ocsf-1.8.0-4002-http_activity*` — HTTP requests;
- `ocsf-1.8.0-2004-detection_finding*` — Suricata alerts.

The lab verifies the Suricata sensor path and one IDS signature, not a real
external AI provider.

## Identity and provisioning

The production model is **one pod = one agent + Suricata sidecar**: the sensor
sees only that agent's traffic, so one `consumer_id` per pod is correct and no
per-event mapping is needed. The pod annotation carries
`alertflex.io/consumer-id`; the same value is used by the proxy for the agent's
API key. The pod layout, shipper wiring and trade-offs are described in
[identity provisioning guide](../IDENTITY-PROVISIONING.md). The current
Compose lab is a shared sensor demo, not a multi-agent attribution proof.

```text
traffic generator
  ├─ DNS query ───────────────► dns (CoreDNS 172.28.0.20)
  ├─ TLS ClientHello ────────► tls (SNI api.anthropic.com / example.org)
  └─ HTTP tools/call ────────► http (172.28.0.40)
                                      │
                                      ▼
                              Suricata (host net, br-<network-id>)
                                      │
                              shipper (tls/dns/flow/http/alert)
                                      │
                                      ▼
                                   Redis log_suri
                                      │
                                      ▼
                         Altprobe (SOURCES_SURICATA_REDIS)
                                      │
                                      ▼
                 OCSF 4001 / 4002 / 4003 / 2004 -> OpenSearch
```

## Components

| Service | Role |
|---|---|
| `traffic` | Generates deterministic LLM-like DNS, TLS and HTTP traffic on the lab bridge |
| `dns` | CoreDNS local resolver; answers every A query with the TLS endpoint |
| `tls` | Local TLS endpoint with SNI `api.anthropic.com`; no external provider |
| `http` | Local HTTP endpoint for the MCP `tools/call` alert and a benign control |
| `suricata` | Real Suricata 7.0 on the host network, captures the lab `br-<network-id>` bridge; loads `ids-rules/suricata.rules` |
| `shipper` | Shared `connectors/shipper_altprobe`; normalises Suricata records and pushes to `log_suri` |
| `altprobe` | Collector with only the Suricata source |
| `opensearch` / `opensearch-dashboards` | OCSF storage and dashboards |

## Start

```bash
# From the repository root
python3 labs/run_source_lab.py suricata start
```

The runner creates a unique `LAB_RUN_ID`; the traffic generator uses it in a
DNS name (`run-<run-id>.api.anthropic.com`), so tests reject old events.

## Open

- OpenSearch: `http://127.0.0.1:19200`
- Dashboards: `http://127.0.0.1:5601/app/dashboards`
- TLS/SNI: `Network Activity (4001) - TLS/SNI Overview`
- Flows: `Network Activity (4001) - Flows`
- DNS: `DNS Activity (4003) - Query Overview`
- Detection findings: `OCSF Detection Findings`

## Test

```bash
python3 labs/run_source_lab.py suricata test
```

Expected: `status=PASS checks=6`.

The test verifies:

1. OCSF 4001 has TLS SNI `api.anthropic.com` and a non-LLM `example.org` SNI
   with `unmapped.source_event_type=tls`.
2. OCSF 4003 has the run-specific DNS query and `example.org` in
   `query.hostname`.
3. OCSF 4001 has a flow with non-zero `traffic.bytes`/`traffic.packets` and
   `connection_info.direction_id=0` (unknown network boundary). If EVE reports
   `to_server` or `to_client`, that value is available in `unmapped.source_direction`.
4. OCSF 4002 contains the benign `GET /health` request with
   `unmapped.source_event_type=http` and `activity_id=3`.
5. OCSF 2004 contains a finding for SID `1000105` (`SIG_HTTP_MCP_TOOLS_CALL`)
   with `unmapped.source_event_type=alert` and `action_id=3` (Observed).
6. No TLS document is stored as OCSF 4007 SSH Activity.

The rule/config test runs in the Suricata container before capture; a sensor
that loads zero custom signatures is not considered healthy.

## Stop

```bash
python3 labs/run_source_lab.py suricata stop
```

`stop` and a plain `docker compose down` keep OpenSearch data, Suricata logs
and spool volumes. A new run receipt scopes verification to fresh events.

## Security notes

- This lab is local-only. Published ports bind `127.0.0.1`, OpenSearch runs with
  its security plugin disabled and the credentials are lab placeholders.
- The `suricata` container runs `privileged` on `network_mode: host` because it
  needs raw packet capture of the lab bridge. Run it on a disposable host or lab
  VM, not on a shared or production machine.
- The traffic generator only talks to the local `dns`, `tls` and `http`
  containers; no external provider is contacted.

## Notes

- No real Anthropic/OpenAI endpoint is contacted. TLS, DNS and HTTP are local.
- The traffic generator is intentionally a simple container, so the test is
  about Suricata and the shipping path, not about a coding agent.
- The custom rules are mounted read-only at
  `/etc/suricata/rules/altprobe.rules`; `suricata -T -S` validates them at start.
- The run receipt records container/image/start time and the release package digest; a
  restart or release/lab change requires a new `start`.
