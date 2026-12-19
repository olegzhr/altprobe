# Connectors

Connect Altprobe to the traffic sources and destinations you already use.
Altprobe normalizes gateway, runtime and network records into OCSF, correlates
supported signals and sends the result to your SIEM.

## Inputs

| Connector | What it does |
|---|---|
| [`APISIX`](apisix/README.md) | Collects APISIX gateway traffic through Redis |
| [`Envoy / Agent Router`](envoy/README.md) | Collects Envoy access logs, including Agent Router |
| [`log-shipper`](log-shipper/README.md) | Sends Suricata, OpenShell and Falco logs to Redis for Altprobe |

## OpenSearch

[OpenSearch assets](opensearch/README.md) configure index templates, pipelines
and dashboards for the collected telemetry.

## Next steps

- [Run a lab](../labs/README.md)
- [Identity provisioning](../labs/IDENTITY-PROVISIONING.md)
- [Main README](../README.md)

Synchronous policy enforcement belongs to ctrlprobe, not Altprobe.
