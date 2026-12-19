# Labs

**Inventory, Monitoring & Control for AI, API and MCP.**

Altprobe labs are self-contained environments for seeing the collector work on
real gateway, runtime and network traffic. Run one to understand what Altprobe
collects, then connect your own gateway and agent runtime.

Each lab uses the published Altprobe release package, a local Docker Compose
stack and, where needed, local mock services.

## Labs

| Lab | What it demonstrates |
|---|---|
| [`lab_apisix`](lab_apisix/README.md) | APISIX gateway telemetry and the embedded WAF |
| [`lab_agent_router`](lab_agent_router/README.md) | Envoy telemetry for Agent Router |
| [`lab_nemo`](lab_nemo/README.md) | NeMo Guardrails with LangChain and a mock LLM |
| [`lab_suricata`](lab_suricata/README.md) | Suricata DNS, TLS, HTTP, flow and IDS events |
| [`lab_openshell`](lab_openshell/README.md) | Native OpenShell microVM telemetry and policy outcomes |
| [`lab_openshell_claude`](lab_openshell_claude/README.md) | Experimental: Claude Code, Prempti and Falco inside a microVM |
| [`lab_openshell_two_vm`](lab_openshell_two_vm/README.md) | Two OpenShell microVMs with a shared identity map |
| [`lab_prempti_claude`](lab_prempti_claude/README.md) | Claude Code tool events with Prempti and Falco |
| [`lab_prempti_langchain`](lab_prempti_langchain/README.md) | LangChain callbacks and URL guardrails |

## Start

The APISIX lab is the fastest way to explore Altprobe:

```bash
cd labs/lab_apisix
docker compose up -d --build --wait --wait-timeout 900
```

Open:

- OpenSearch Dashboards: <http://localhost:5601/app/dashboards>
- Gateway: <http://localhost:9080>

To send sample traffic and run the checks:

```bash
cd labs/tests
python3 -m pip install -r requirements.txt
LAB_GATEWAY=apisix LAB_INDEX_WAIT=60 python3 run_tests.py
```

Use `LAB_GATEWAY=agent_router` for the Agent Router lab. Each lab README describes
its own configuration and verification steps.

## Lab safety

These stacks are for local evaluation, not shared or production hosts.

- Keep published ports on `127.0.0.1`.
- Treat demo credentials and keys as placeholders.
- Preserve volumes, PKI and original reports when rerunning a lab.
- OpenShell native labs need Linux/WSL2, `/dev/kvm` and a Linux-filesystem VM
  state directory.
- Run one lab at a time; source and gateway labs share host resources.

## More

- [Identity provisioning](IDENTITY-PROVISIONING.md)
- [Connectors](../connectors/README.md)
- [OpenSearch assets](../connectors/opensearch/README.md)
- [OpenShell native verification](lab_openshell/README.md)
- [Main README](../README.md)
