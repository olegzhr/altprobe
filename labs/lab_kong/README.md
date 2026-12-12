# Altprobe lab - Kong OSS

Self-contained Kong OSS lab with local MCP, REST and OpenAI-compatible demo traffic.
No external LLM provider is contacted.

Kong `3.9.1` bundles the native AI Gateway plugin (`ai-proxy`, available since
Kong 3.6), so the AI route `POST /ai-gateway/v1/chat/completions` runs through
`ai-proxy` with an OpenAI-compatible provider and a server-side credential
instead of a plain proxy pass-through. `ai-proxy` pins the model name, so the
plugin and the mock catalog use the same `demo-model`; a client asking for
another model gets `400 cannot use own model`.

Altprobe collects Kong plugin logs and native Kong OTEL spans, and writes OCSF
events and OTLP/JSON traces to OpenSearch. The plugin captures request and
response bodies (bounded by `max_body_size`, with truncation flags), so OCSF
events for this gateway carry content.

## Start

```bash
cd labs/lab_kong
docker compose up -d --build --wait --wait-timeout 600
```

The image installs the published Altprobe release package (`altprobe_1.0.2_amd64.deb`) using the shared [`labs/common/altprobe/Dockerfile`](../common/altprobe/Dockerfile) and verifies it against the release `SHA256SUMS`. Run one lab at a time; all gateway labs share host ports.

## Open

- Gateway: `http://localhost:9080`
- AI route: `POST http://localhost:9080/ai-gateway/v1/chat/completions` (`ai-proxy`)
- OpenSearch: `http://localhost:9200`
- Dashboards: `http://localhost:5601/app/dashboards`

## Test

```bash
cd ../tests
python3 -m pip install -r requirements.txt
LAB_GATEWAY=kong LAB_INDEX_WAIT=60 python3 run_tests.py
```

## Stop

```bash
docker compose down
```

Plain `down` preserves indexed data and spool volumes.

## Integration scope

In this standalone lab, the Kong plugin sends request and response records
through Redis for OCSF export. Native Kong spans go to a separate HTTP OTLP
receiver. Both paths are visible in OpenSearch. Optional Ollama/NeMo content
inspection uses `EXT_GUARD_OLLAMA_*` and `EXT_GUARD_NEMO_*` on the collector.

The optional Alertflex integration passed in `test-labs/lab_gateway_compat`
with that lab's Lua `alertflex-auth` adapter.

For dedicated integrations use [NeMo](../lab_nemo/README.md),
[Trivy SBOM](../lab_sbom/README.md), [Suricata](../lab_suricata/README.md) or
[OpenShell](../lab_openshell/README.md). Their test entry points differ from
the shared gateway suite; see the [lab catalog](../README.md).
The common Altprobe image contains `/usr/local/share/altprobe/release-receipt.json` with the release package and installed binary hashes. A previous PASS does not verify a newly built image.
