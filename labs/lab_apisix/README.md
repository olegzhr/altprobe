# Altprobe lab - APISIX

Self-contained APISIX lab with local MCP, REST and OpenAI-compatible demo traffic.
No external LLM provider is contacted.

The gateway image is `apache/apisix:3.13.0-debian`, which ships the built-in
`ai-proxy` plugin used by the lab AI route
`POST /ai-gateway/v1/chat/completions` (OpenAI-compatible provider, server-side
credential, mock upstream).

Altprobe collects gateway logs, native APISIX OTEL spans and SBOM findings, and
writes OCSF events and OTLP/JSON traces to OpenSearch.

## Start

```bash
cd labs/lab_apisix
docker compose up -d --build --wait --wait-timeout 600
```

The image installs the published Altprobe release package (`altprobe_1.0.2_amd64.deb`) using the shared [`labs/common/altprobe/Dockerfile`](../common/altprobe/Dockerfile) and verifies it against the release `SHA256SUMS`. Run one lab at a time; all gateway labs share host ports.

## Open

- Gateway: `http://localhost:9080`
- OpenSearch: `http://localhost:9200`
- Dashboards: `http://localhost:5601/app/dashboards`

## Test

```bash
cd ../tests
python3 -m pip install -r requirements.txt
LAB_GATEWAY=apisix LAB_INDEX_WAIT=60 python3 run_tests.py
```

## Stop

```bash
docker compose down
```

Plain `down` preserves indexed data and spool volumes.

## Integration scope

In this standalone lab, the gateway logger sends request and response records
through Redis for OCSF export. Native APISIX spans go to a separate OTLP
receiver. Both paths are visible in OpenSearch. Optional Ollama/NeMo content
inspection uses `EXT_GUARD_OLLAMA_*` and `EXT_GUARD_NEMO_*` on the collector.

The optional Alertflex integration is verified in the workspace labs
`test-labs/lab_auth_pii` and `test-labs/lab_mvp_e2e`.

For dedicated integrations use [NeMo](../lab_nemo/README.md),
[Trivy SBOM](../lab_sbom/README.md), [Suricata](../lab_suricata/README.md) or
[OpenShell](../lab_openshell/README.md). Their test entry points differ from
the shared gateway suite; see the [lab catalog](../README.md).
The common Altprobe image contains `/usr/local/share/altprobe/release-receipt.json` with the release package and installed binary hashes. A previous PASS does not verify a newly built image.
