# Altprobe lab - Agent Router telemetry

This standalone lab runs Envoy from the Agent Router CLI image with a static
configuration and local MCP, REST and OpenAI-compatible demo endpoints.
The route `/ai-gateway/v1/chat/completions` rewrites requests to the mock's
`/test-api/v1/chat/completions` endpoint.

Altprobe uses `ALTPROBE_GATEWAY_TYPE=envoy`. The log collector tails Envoy's JSON
access log and exports OCSF events to OpenSearch. A separate OTLP receiver
collects Envoy's native gRPC spans. The gateway suite checks both paths.

The optional Alertflex authorization flow, native AI routing, and quotas
are exercised in the separate Kubernetes workspace lab
[`test-labs/lab_agent_router`](../../../test-labs/lab_agent_router/README-RU.md).

## Start

```bash
cd labs/lab_agent_router
docker compose up -d --build --wait --wait-timeout 600
```

The image installs the published Altprobe release package (`altprobe_1.0.2_amd64.deb`) using the shared [`labs/common/altprobe/Dockerfile`](../common/altprobe/Dockerfile) and verifies it against the release `SHA256SUMS`. Run one lab at a time; all gateway labs share host ports.

## Open

- Gateway: `http://localhost:9080`
- AI route: `POST http://localhost:9080/ai-gateway/v1/chat/completions`
- OpenSearch: `http://localhost:9200`
- Dashboards: `http://localhost:5601/app/dashboards`

## Test

```bash
cd ../tests
python3 -m pip install -r requirements.txt
LAB_GATEWAY=agent_router LAB_INDEX_WAIT=60 python3 run_tests.py
```

`LAB_GATEWAY` names the lab (`agent_router`) and drives `host_name` and the
native trace service name; the collector still reports the Envoy gateway type.

## Stop

```bash
docker compose down
```

Plain `down` preserves indexed data and spool volumes.

## Integration scope

Use the OCSF HTTP activity records to inspect captured request and response
bodies. Use the OTLP spans to verify trace propagation by trace ID and parent
span ID. Optional Ollama/NeMo content inspection uses `EXT_GUARD_OLLAMA_*` and
`EXT_GUARD_NEMO_*` on the collector.

For dedicated integrations use [NeMo](../lab_nemo/README.md),
[Trivy SBOM](../lab_sbom/README.md), [Suricata](../lab_suricata/README.md) or
[OpenShell](../lab_openshell/README.md). Their test entry points differ from
the shared gateway suite; see the [lab catalog](../README.md).
The common Altprobe image contains `/usr/local/share/altprobe/release-receipt.json` with the release package and installed binary hashes. A previous PASS does not verify a newly built image.
