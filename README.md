<div align="center">

# Altprobe

![License](https://img.shields.io/badge/License-Apache%202.0-blue)
![Live Labs](https://img.shields.io/badge/Live-Labs-brightgreen)
![AI Assisted](https://img.shields.io/badge/AI-Assisted-blueviolet)

**See what your AI agents do. Keep the evidence.**

</div>

Altprobe is a free, open-source collector & correlator for Inventory, Monitoring & Control for AI, API and MCP. It turns gateway traffic, MCP and A2A activity, agent runtime events, network observations and OpenTelemetry traces into OCSF 1.8 evidence that your security team can search and view.

<div align="center">
  <img src="img/ocsf_sources.png" alt="OCSF events by source in OpenSearch" width="850" />
</div>

## Why Altprobe

- **Bring activity into one view.** See API, MCP, A2A, agent runtime and network activity in one searchable place.
- **Detect supported risks.** Identify tool abuse, credential transfer, data exfiltration, prompt attacks, runtime alerts and direct calls to model providers.
- **Keep your stack.** Work with the gateway you already run, export to OpenSearch, Splunk or Graylog, and connect Alertflex only if you need policy decisions.
- **Start quickly.** Use a ready-to-run lab, generate real traffic and inspect the evidence in minutes.

## Try it in 15 minutes

You need Git, Docker with Compose, and Python with pip. The lab starts APISIX, Altprobe and OpenSearch.

```bash
git clone https://github.com/olegzhr/altprobe.git
cd altprobe/labs/lab_apisix
docker compose up -d --build

python -m pip install -r requirements.txt
LAB_GATEWAY=apisix LAB_INDEX_WAIT=60 python run_tests.py
```

Then open <http://localhost:5601/app/dashboards> and explore the collected events.

## What Altprobe collects

| Area | Sources | What you see |
|---|---|---|
| Gateway | APISIX, Agent Router (Envoy) | HTTP, MCP and A2A activity |
| Runtime and sandbox | OpenShell, Falco, Prempti | Process, file, network and tool events, policy outcomes |
| Network | Suricata | DNS, TLS, flows, HTTP and direct calls to LLM providers that bypass the gateway |
| MCP/A2A guard | Altprobe API Guard | Tool abuse, credential transfer, data exfiltration and agent-to-agent activity |
| LLM content | Ollama, NeMo Guardrails | Optional asynchronous checks of captured request and response content |
| Traces | OTLP over gRPC or HTTP | Distributed traces from apps and gateways |

## What Altprobe detects

- **Embedded WAF:** ModSecurity with OWASP CRS for protected HTTP traffic.
- **MCP/A2A guard:** API Guard rules for tool abuse, credential transfer, data exfiltration and protocol misuse.
- **Runtime signals:** OpenShell sandbox events, Falco and Prempti runtime events, including coding-agent tool activity.
- **LLM checks:** optional Ollama or NeMo Guardrails verdicts for captured content.
- **Correlation:** risk scoring and MITRE ATLAS mapping for supported gateway and runtime signals.

## How it works

Altprobe sits beside your AI gateway and agent runtime. It reads their logs, normalizes the records into OCSF, correlates supported signals and sends events and traces to your SIEM.

```mermaid
flowchart TB
    Agent["AI agent"]
    GW["AI/API gateway<br/>APISIX · Agent Router"]
    Net["Suricata IDS"]

    subgraph Sources["Runtime, Sandbox"]
        P["Prempti hook"] -->|coding_agent events| F["Falco"]
        O["OpenShell"]
    end

    subgraph Ingest["Altprobe"]
        Files["File input"]
        Redis["Redis input"]
        OTLP["OTLP trace receiver<br/>gRPC or HTTP"]
        Events["Collector and correlator"]
        Files --> Events
        Redis --> Events
    end

    Agent -->|LLM, MCP and A2A traffic| GW
    Agent -.-> P
    GW -->|Access logs| Logs["Log records"]
    F -->|Falco JSON alerts| Logs
    O -->|Native OCSF| Logs
    Net -->|EVE JSON| Logs
    Logs -->|Local log files| Files
    Logs -->|Redis lists| Redis
    Traces["Instrumented apps and gateways"] -->|OTLP spans| OTLP
    Events -->|OCSF events| SIEM["OpenSearch · Splunk · Graylog"]
    OTLP -->|Trace export| SIEM
```

```mermaid
flowchart LR
    G["Gateway HTTP logs"] -->|HTTP activity| Events
    F["Falco runtime alerts<br/>Falco + Prempti"] -->|Falco JSON| Events
    N["Suricata EVE JSON"] -->|Network and IDS events| Events
    O["OpenShell"] -->|Sandbox events| Events

    subgraph Altprobe["Altprobe"]
        Events["OCSF processing and correlation"]
        Trace["OTLP receiver and trace spool"]
    end

    T["OpenTelemetry"] -->|gRPC or HTTP| Trace
    Events -.->|Captured content| Guard["Ollama / NeMo Guardrails"]
    Guard -.->|Verdicts| Events
    Events -->|OCSF events| SIEM["OpenSearch · Splunk · Graylog"]
    Trace -->|OTLP/JSON traces| SIEM
    Events -.->|Inventory and incidents| AF["Alertflex"]
```

> **Sensitive data:** Altprobe can process request and response bodies. Restrict access to your sinks, protect credentials and set retention according to your policy.

## Screenshots

Altprobe ships with **18 ready-to-use OpenSearch dashboards**, including solution overview, AI/MCP signals, agent correlations, MCP tool watchlist, API Guard, detection findings, API/HTTP/network/TLS views, MITRE ATLAS and OTel traces.

Examples:

| AI/MCP signals | MITRE ATLAS coverage |
|---|---|
| ![AI/MCP signals](img/mcp_signals.png) | ![MITRE ATLAS coverage](img/mitre_atlas.png) |

![Network flows coverage](img/network_flows.png)

## Install

The collector is distributed as `altprobe_1.0.2_amd64.deb` in the [v1.0.2 GitHub release](https://github.com/olegzhr/altprobe/releases/tag/v1.0.2). Verify the package against `SHA256SUMS` before installing:

```bash
base=https://github.com/olegzhr/altprobe/releases/download/v1.0.2
curl -fsSLO "$base/altprobe_1.0.2_amd64.deb"
curl -fsSLO "$base/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing
sudo apt-get install -y ./altprobe_1.0.2_amd64.deb
```

Configure it in `/etc/altprobe/altprobe.yaml` or with environment variables.

## Ready-to-run labs

Each lab uses the published release package and a local Docker Compose stack.

| Lab | Focus |
|---|---|
| [APISIX](labs/lab_apisix/README.md) | Gateway telemetry and WAF |
| [Agent Router](labs/lab_agent_router/README.md) | Envoy telemetry |
| [NeMo Guardrails](labs/lab_nemo/README.md) | NeMo with LangChain and a mock LLM |
| [Suricata](labs/lab_suricata/README.md) | Network detections |
| [OpenShell](labs/lab_openshell/README.md) | Native OpenShell microVM telemetry |
| [OpenShell + Claude](labs/lab_openshell_claude/README.md) | Experimental: Claude Code, Prempti and Falco inside a microVM |
| [OpenShell two-VM](labs/lab_openshell_two_vm/README.md) | Two microVMs with native identity mapping |
| [Prempti + Claude](labs/lab_prempti_claude/README.md) | Claude Code tool events in OpenSearch |
| [Prempti + LangChain](labs/lab_prempti_langchain/README.md) | LangChain callbacks and URL guardrails |

See [all labs](labs/README.md) for security notes, test commands and source labs.

## Documentation

- [Labs and integration scenarios](labs/README.md)
- [Gateway, shipper and OpenSearch connectors](connectors/README.md)
- [OpenSearch templates and dashboards](connectors/opensearch/README.md)
- [Identity provisioning](labs/IDENTITY-PROVISIONING.md)
- [OpenShell lab and native verification](labs/lab_openshell/README.md)
- [Alertflex](https://alertflex.org) — optional inventory, monitoring and control layer

## License

Apache 2.0
