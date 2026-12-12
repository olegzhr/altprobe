# Connectors

Reusable gateway and sink integrations for Altprobe. Each connector contains
the telemetry integration source. The matching labs live in [`labs/`](../labs/README.md)
and the shared tests in [`labs/tests/`](../labs/tests/README.md). Synchronous PEP
adapters belong to ctrlprobe.

| Connector | Transport | Altprobe source |
|---|---|---|
| [`apisix`](apisix/README.md) | APISIX `redis-logger` → Redis | `SOURCES_PROXY_REDIS` |
| [`envoy`](envoy/README.md) | Envoy access log (also Agent Router) → JSON-lines file | `SOURCES_PROXY_LOG` |
| [`kong`](kong/README.md) | Kong Lua plugin → Redis | `SOURCES_PROXY_REDIS` |
| [`shipper`](shipper/README.md) | Suricata/OpenShell/Falco JSONL → Redis | Per-source `SOURCES_*_REDIS` |
| [`opensearch`](opensearch/README.md) | OCSF templates, dashboards, provisioning | `SINKS_OPENSEARCH_URL` |

Altprobe normalizes gateway and IDS records to OCSF. The in-band correlator
processes HTTP, MCP and API activity. Altprobe exports Suricata network
observations, Falco runtime alerts and native OpenShell sandbox events directly
to the configured log destinations. For gateway events, identity comes from the
authenticated consumer when available, otherwise from the observed source
address. Client identity headers are not trusted.

APISIX exports the request start as `timestamp_ms` and the listener as
`server_addr` and `server_port`. Altprobe uses the listener for the HTTP
destination and preserves the request host in its HTTP metadata. Out-of-band
shipper inputs require a provisioned numeric Consumer ID. See the
[identity provisioning guide](../labs/IDENTITY-PROVISIONING.md).

Discovery records also carry `gateway_origin_id` and a stable per-request
`request_id`. Configure a unique origin for each gateway instance; keep it
unchanged while replaying/retrying that instance's telemetry. Use
`gateway_origin_id` in APISIX/Kong and the literal access-log field in Envoy
(including Agent Router). Lua connectors default to a local hostname-based
identity; Envoy requires an explicit origin or `node.id`. The origin is
deployment configuration, never a client header.

Envoy's `node.id` property follows the [Wasm attribute API](https://www.envoyproxy.io/docs/envoy/v1.30.6/intro/arch_overview/advanced/attributes).
Keep [request ID generation](https://www.envoyproxy.io/docs/envoy/v1.28.3/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto)
enabled in the Envoy HTTP connection manager.

The gateway labs exercise the connectors end to end; see
[`labs/tests`](../labs/tests/README.md).

## Guard and source integrations

Configure Ollama and NeMo independently under `guardrails.ext_guard` or with `EXT_GUARD_OLLAMA_*` and `EXT_GUARD_NEMO_*`.
Altprobe submits captured LLM bodies asynchronously and records the verdict
as OCSF 6003 detection evidence. In [lab_nemo](../labs/lab_nemo/README.md),
NeMo's input rail makes the decision for live requests routed to it.
A `Safe` assessment requires evidence from NeMo that its input rail completed.
Missing evidence produces `invalid_verdict`.

The shared shipper feeds [Suricata](../labs/lab_suricata/README.md),
[OpenShell](../labs/lab_openshell/README.md) and Falco. [SBOM](../labs/lab_sbom/README.md)
uses the native Trivy/CycloneDX scanner and does not need a gateway connector.
See the [lab catalog](../labs/README.md) for run receipts and verification commands.
