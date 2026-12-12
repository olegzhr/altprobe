# Envoy (and Agent Router) → Altprobe

Envoy's Lua HTTP filter captures request/response data and MCP fields into
dynamic metadata; the JSON access logger writes one line per request. Altprobe
reads the file through `SOURCES_PROXY_LOG`.

Agent Router is the Envoy AI Gateway data plane, so it uses this connector
unchanged with `ALTPROBE_GATEWAY_TYPE=envoy`; its Kubernetes control plane is
covered by `test-labs/lab_agent_router`.

## Install

1. Merge `envoy.yaml` into the Envoy bootstrap configuration.
2. Point the `app` cluster at your upstream.
3. Create a writable access-log directory, for example:

```bash
mkdir -p /var/log/envoy
touch /var/log/envoy/access.log
```

## Altprobe

```yaml
sources:
  proxy_log: /var/log/envoy/access.log
  proxy_redis: ""
```

`max_body` caps captured bodies (4096 request / 8192 response). The filter does
not trust client identity headers; identity comes from an authenticated
principal when the deployment supplies one, otherwise from `remote_addr`.

## Lab and content inspection

Use the [Agent Router lab](../../labs/lab_agent_router/README.md) (Envoy data
plane with the AI route) and the
[integration catalog](../README.md). Native OTLP uses a separate collector in TRACE_MODE=external; access logs use internal mode.
Optional Ollama/NeMo inspection is configured on Altprobe through `EXT_GUARD_OLLAMA_*` and `EXT_GUARD_NEMO_*`;
it consumes the captured request/response bodies and writes OCSF assessments.
Capture limits remain significant: incomplete or oversized bodies must not be
interpreted as a successful content check.
