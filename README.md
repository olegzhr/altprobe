<div align="center">

# Altprobe

![License](https://img.shields.io/badge/License-Apache%202.0-blue).
![Live Labs](https://img.shields.io/badge/Live-Labs-brightgreen)
![AI Assisted](https://img.shields.io/badge/AI-Assisted-blueviolet)

</div>

Altprobe is the free, standalone, open-source telemetry collector for the **Inventory, Monitoring & Control for AI, API and MCP** platform, licensed under Apache 2.0. It collects AI gateway traffic, MCP and A2A activity, agent runtime and sandbox events, network observations and OpenTelemetry traces. Altprobe normalizes security and audit events into OCSF, correlates supported detection signals, and exports telemetry to OpenSearch, Splunk, or Graylog.

<div align="center">
  <img src="img/ocsf_sources.png" alt="Altprobe OCSF Security Telemetry in OpenSearch" width="850" />
</div>

## 5-Minute Quickstart

Spin up a self-contained local lab with **Apache APISIX** (AI/MCP Gateway), **Altprobe** (with ModSecurity CRS + internal MCP guard), and **OpenSearch** pre-configured with OCSF dashboards:

```bash
git clone https://github.com/olegzhr/altprobe.git
cd altprobe/labs/lab_apisix

# Start the gateway, Altprobe collector, and OpenSearch stack
docker compose up -d --build

# Run the built-in tests to simulate normal and malicious MCP/API traffic
python -m pip install -r requirements.txt
LAB_GATEWAY=apisix LAB_INDEX_WAIT=60 python run_tests.py
```

Once the test completes, open OpenSearch Dashboards to inspect events - `http://localhost:5601/app/dashboards`

<div align="center">
  <img src="img/mitre_atlas.png" alt="Altprobe OCSF Security Telemetry in OpenSearch" width="850" />
</div>

### Explore other ready-to-run labs
All labs have Docker Compose stacks under [`labs/`](labs/README.md).
All of them install the published Altprobe release package through
[`labs/common/altprobe/Dockerfile`](labs/common/altprobe/Dockerfile) and verify it
against the release `SHA256SUMS`. The shared image never compiles this
repository or copies a local binary; collector changes must be republished in the
release package before a lab run proves them.

| Lab | Focus |
|---|---|
| [`lab_apisix`](labs/lab_apisix/README.md) | APISIX gateway telemetry and the prebuilt WAF |
| [`lab_agent_router`](labs/lab_agent_router/README.md) | Envoy telemetry for Agent Router with a local demo route |
| [`lab_nemo`](labs/lab_nemo/README.md) | NeMo Guardrails with LangChain, APISIX and a mock LLM |
| [`lab_suricata`](labs/lab_suricata/README.md) | Suricata TLS, DNS, flow, HTTP and detection findings |
| [`lab_openshell`](labs/lab_openshell/README.md) | NVIDIA OpenShell microVM native OCSF telemetry |
| [`lab_prempti_claude`](labs/lab_prempti_claude/README.md) | Claude Code with a local mock model, Prempti and Falco events in OpenSearch |
| [`lab_prempti_langchain`](labs/lab_prempti_langchain/README.md) | LangChain callbacks, URL guardrails and OCSF activity classes |

Every gateway lab receives two channels: the gateway log stream through the
log-based collector, and native OTLP traces through a separate `altprobe-otel`
container (`TRACE_MODE=external`). The OTLP receiver implements the trace
service only; OTLP logs are not accepted. Source labs do not run a receiver.

## Monitoring architecture

Altprobe collects gateway traffic alongside runtime and network observations. Log inputs use files or Redis according to the connector. Instrumented applications and gateways send traces directly to the OTLP receiver.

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

## Data flow overview

The collector normalizes incoming records, scores supported signals, and exports events and traces to the configured sinks. Guardrails and Alertflex integrations are optional.

```mermaid
flowchart LR
    G["Gateway HTTP logs"] -->|HTTP activity| Events
    F["Falco runtime alerts<br/>Falco + Prempti"] -->|Falco JSON| Events
    N["Suricata EVE JSON"] -->|Network and IDS events| Events
    O["OpenShell"] -->|Sandboxes events| Events

    subgraph Altprobe["Altprobe"]
        Events["OCSF processing and correlation"]
        Trace["OTLP receiver and trace spool"]
    end

    T["OpenTelemetry"] -->|gRPC or HTTP| Trace
    Events -.->|Captured content| Guard["Ollama / NVIDIA NeMo Guardrails"]
    Guard -.->|Asynchronous verdicts| Events
    Events -->|OCSF events| SIEM["OpenSearch · Splunk · Graylog"]
    Trace -->|OTLP/JSON traces| SIEM
    Events -.->|Inventory and incidents| AF["Alertflex"]
```

| Capability | What Altprobe observes |
|---|---|
| AI gateway traffic | APISIX and Agent Router (Envoy) request/response metadata, HTTP activity, MCP profile |
| MCP and A2A actions | Tool calls, agent-to-agent calls, credential and data-transfer patterns through the internal guard |
| LLM content | Captured request and response bodies assessed asynchronously by the enabled Ollama and NeMo Guardrails providers, with verdicts recorded as OCSF 6003 evidence |
| Model provider egress | Suricata with IDS rules flags direct connections to unknown LLM providers outside the AI Gateway — DNS, TLS SNI, HTTP host and flow evidence, including traffic that bypasses the gateway |
| Agent sandbox | Native OCSF events for process activity, application lifecycle, authentication and policy outcomes, when emitted by the sandbox or workload |
| Agent runtime | Falco alerts for process, file, network, container and Kubernetes activity. Falco with Prempti adds coding-agent tool-call events. Altprobe exports these alerts as OCSF findings and scores mapped rules. |
| Distributed traces | OTLP traces over gRPC/HTTP from AI services, with a durable spool |
| In-band correlation | Risk scoring for application-layer activity, MITRE ATLAS mapping and optional Alertflex incident delivery |

### Visibility by plane
- **In-band** The gateway's internal Log Plugin captures HTTP request/response
metadata and bodies. API Guard adds semantic MCP/A2A detection, the
correlator adds risk scoring and MITRE ATLAS mapping, and CRS verdicts cover
proxied requests and responses.

- **Out-of-band - Sandbox runtime events** Altprobe ingests native OCSF from
OpenShell and preserves the producer's class IDs. HTTP records use the same
URL and message field types as gateway records. Depending on the source,
events can show process activity, authentication, application lifecycle and
policy outcomes such as denied connections.

- **Out-of-band - Network observations** Suricata runs with IDS rules that flag
direct connections to unknown LLM providers outside the AI Gateway. EVE
provides DNS, TLS SNI, HTTP host and flow metadata, so Altprobe can surface
activity such as a service or agent contacting a model provider directly —
including traffic that never passes through the gateway.

Altprobe exports all out-of-band sources directly to the SIEM. The in-band
correlator processes HTTP and its application-layer detection signals, and also
scores mapped Falco runtime alerts. When a Suricata IDS alert includes an HTTP
observation, that observation can enter the HTTP inspection pipeline.

Deployments that use Alertflex can map authenticated Consumers to runtime and
network observations. See the [identity provisioning guide](labs/IDENTITY-PROVISIONING.md).

[Suricata lab](labs/lab_suricata/README.md) · [OpenShell lab](labs/lab_openshell/README.md)

## Sources and SIEM destinations

Altprobe normalizes security events to OCSF 1.8.0 and exports traces as
OTLP/JSON. OpenSearch, Splunk and Graylog can each select their own OCSF,
HTTP and OTEL streams with `*_types`. The optional Alertflex integration
receives inventory, incidents and triggered traces.

| Source | Input | OCSF 1.8.0 output | OpenSearch | Splunk HEC | Graylog GELF | Alertflex | Lab |
|---|---|---|---|---|---|---|---|
| APISIX, Agent Router (Envoy) | Gateway logs, file or Redis list (`proxy_log` / `proxy_redis`) | 4002 HTTP Activity | yes | yes | yes | incidents | `lab_apisix`, `lab_agent_router` |
| Prebuilt WAF (ModSecurity + OWASP CRS) | CRS verdicts for proxied requests and responses | 2004 Detection Finding | yes | yes | yes | incidents | gateway labs |
| Internal guard (MCP/A2A semantics) | Parsed request metadata and bodies | 6003 API Activity | yes | yes | yes | incidents | gateway labs |
| In-band correlator | HTTP, MCP and API events with application-layer detection signals | 6003 API Activity | yes | yes | yes | incidents | gateway labs |
| Suricata | EVE JSON, file or Redis (`suricata_log` / `suricata_redis`) | 4003 DNS, 4001 network/TLS/flows, 4002 HTTP, 2004 alerts | yes | yes | yes | incidents | `lab_suricata` |
| Falco | Runtime alerts as Falco JSON, file or Redis (`falco_log` / `falco_redis`) | 2004 Detection Finding | yes | yes | yes | incidents | [`lab_prempti_claude`](labs/lab_prempti_claude/README.md), [`lab_openshell_claude`](labs/lab_openshell_claude/README.md) |
| Falco + Prempti | Coding-agent tool events from `coding_agent` in Falco JSONL | 2004 Detection Finding; 6003 and 1001 for LangChain lifecycle | yes | yes | yes | incidents for mapped rules | [`lab_prempti_claude`](labs/lab_prempti_claude/README.md), [`lab_prempti_langchain`](labs/lab_prempti_langchain/README.md), [`lab_openshell_claude`](labs/lab_openshell_claude/README.md) |
| OpenShell | Native supervisor OCSF-JSON, file or Redis | original OCSF classes (4001, 4002, 4007, 2004, 3002, …) | yes | yes | yes | — | `lab_openshell` native mode, [`lab_openshell_claude`](labs/lab_openshell_claude/README.md), [`lab_openshell_two_vm`](labs/lab_openshell_two_vm/README.md) |
| OpenShell simulator | Hand-built OCSF fixture (`unmapped.synthetic=true`) | 0, 1007, 2004, 3002, 4001, 4002, 4007, 5019, 6002, 6003 | yes | yes | yes | — | `lab_openshell` simulator mode |
| Guardrails (Ollama / NeMo) | Captured request/response bodies | 6003 API Activity | yes | yes | yes | incidents | `lab_nemo` |
| OTLP traces | gRPC 4317 / HTTP 4318 from AI services | OTLP/JSON spans | yes | yes | yes | traces | — |

`incidents` means that HIGH/CRITICAL findings are exported through the Alertflex
incident API when `sinks.alertflex.incident_enabled` is set. Alertflex is not a
log sink: it receives inventory and API counters, incidents and
Alertflex-triggered traces.

### Multiple Altprobe instances

Correlation is per `consumer:<rec_id>`, so two Altprobe processes must never
consume the same Consumer's events. Set `sources.proxy_mode: multi`
(`SOURCES_PROXY_MODE=multi`) and match `sources.proxy_redis` and
`sources.proxy_redis_scope` to APISIX `redis_key_prefix` and `redis_key_scope`.
Give each process a distinct `altprobe.probe_name` (`ALTPROBE_PROBE_NAME`); it
is the value used for assignment and metrics.
Use one scope per project and asset, shared by its gateways and probes. The
logger writes `<prefix>:<scope>:c<consumerId>` and
`<prefix>:<scope>:unassigned`. Each probe uses its inventory assignment
and acquires an exclusive five-second Redis lease atomically with the pop.
An inventory older than `sources.proxy_assignment_max_age_sec` (10–3600,
default 75; `SOURCES_PROXY_ASSIGNMENT_MAX_AGE_SEC`) stops queue reads. Multi-mode
refreshes inventory at half that limit, capped at 60 seconds. The Redis ACL for the
probe needs `EVAL`, `GET`, `SET` and `LPOP` on the lists and their lease keys
(`altprobe:reader:{<list key>}`). Routing is derived in Alertflex from the live
set (probes with fresh metrics) and spread by a stable hash; a pin in
`agents.probe_name`, set through `PUT /api/v1/inventory/{asset}/probe-assignment`,
applies only while that probe is live, so a stopped probe hands its Consumers
over automatically. `single` keeps the legacy literal list.

Existing multi-mode deployments should drain their old lists before switching
both configurations to the scoped keys. A new owner builds its correlation
window from the events it consumes. Existing windows live in the old process.

## Sink configuration

| Sink | Protocol | Configuration | Streams and delivery |
|---|---|---|---|
| OpenSearch | HTTP/HTTPS `_bulk`, daily `ocsf-1.8.0-<class>-*` indexes | `sinks.opensearch_url`, `opensearch_user`, `opensearch_pwd`, `opensearch_tls_*`, `opensearch_types` | `OCSF`, `HTTP`, `OTEL`; traces use a durable spool |
| Splunk | HEC JSON, one event per object | `sinks.splunk_url`, `splunk_token`, `splunk_index`, `splunk_tls_*`, `splunk_types` | `OCSF`, `HTTP`, `OTEL` |
| Graylog | GELF 1.1 over HTTP | `sinks.graylog_url`, `graylog_tls_*`, `graylog_types` | `OCSF`, `HTTP`, `OTEL`; raw record in `full_message`, `_ocsf_class_uid`, `_stream`, `_altprobe_source`, `_project_id`, `_pipeline` as fields |
| Alertflex | REST API with collector key | `sinks.alertflex_url`, `alertflex_key`, `sinks.alertflex.*` | inventory and API counters, incidents, triggered traces |

## Alertflex: shadow AI, MCP drift and endpoint policy

Altprobe collects, normalizes and correlates; it does not decide. If you need to
act on what Altprobe sees — find shadow AI, follow MCP drift and control endpoints
with policy — consider [Alertflex](https://alertflex.org), the decision layer that
consumes these events.
Altprobe produces the evidence for these decisions: OCSF 1.8.0 records with
consumer and asset identity, API Guard MCP/A2A findings, CRS findings and traces. Set `sinks.alertflex_url` and `alertflex_key` to send inventory and API
counters, and enable `sinks.alertflex.incident_enabled` to export HIGH/CRITICAL
findings as Alertflex incidents. Everything else can stay in your SIEM — both
paths work independently.

MCP drift is evaluated twice: the catalogue change itself is reported when a
list response differs from the Alertflex baseline, and a call to an object whose
entry was created or changed within `correlator.mcp_drift_window_sec`
(default 1800 seconds, `0` disables) adds `signals.mcp_drift_context`. The
marker is published as `unmapped.mcp_drift_context` with the object and the age
of the change.

## Falco runtime alerts

Falco is an out-of-band runtime sensor. Altprobe reads the Falco JSON alert log
(file) or the Redis list populated by a shipper (`falco_log` / `falco_redis`,
environment variables `SOURCES_FALCO_LOG` / `SOURCES_FALCO_REDIS`). Every alert
becomes one OCSF 2004 Detection Finding. Altprobe copies the full `output_fields`
object to `unmapped.falco` and uses Falco's `output` or its `message` fallback
for the OCSF message and finding description. Because Falco and Prempti emit
`correlation.id` as an unsigned 64-bit value, the collector writes that field as
a decimal string in the OCSF copy; other fields keep their JSON types. File
input tails the log and follows rotation. Redis input uses `LPOP` like the other
sensor sources.

Mapped Falco rule names also enter the correlator through a dedicated queue:
MCP IPC/process/network/tool/secret rules, A2A agent-card, runtime, message,
push-notification and artifact rules, and AI Agent lateral movement. Rules that
do not match a known name are still exported to the SIEM but are not scored.
The rule-to-signal table is in the source and is intentionally narrow: a Falco
signature alone is evidence, not an attack verdict.

Set `falco_consumer_id` (`SOURCES_FALCO_CONSUMER_ID`) to the Alertflex
`agents.rec_id` that owns the workload. That is the same one-pod/one-agent
identity model used by Suricata and OpenShell; without it, runtime findings
cannot join the Consumer's API correlation window. Falco priority is mapped to
OCSF severity (`Critical`/`Alert`/`Emergency` → 5, `Error` → 4, `Warning` → 3,
`Notice` → 2, informational/debug → 1). No Falco rule file is shipped with
Altprobe; deploy rules with Falco.

## Detections

### Prebuilt WAF

The Debian package ships an embedded ModSecurity engine and the OWASP Core Rule
Set 4.29.0 rules under `/etc/altprobe/coreruleset`, so no separate WAF has to be
installed. CRS is activated by creating `crs-setup.conf` from the bundled
`crs-setup.conf.example` and pointing `guardrails.modsec_ruleset`
(`ALTPROBE_MODSEC_RULESET` in Docker mode) at `/etc/altprobe/coreruleset`.
The lab image also adds the `secret_access.conf` rules. Without `crs-setup.conf` the
collector starts with CRS disabled and logs the reason.

Requests and responses are inspected in the collector process; verdicts are
emitted as OCSF 2004 Detection Findings, and the CRS verdict takes priority over
any other rule attribution.

### Internal guard

The internal guard detects semantic threats in API, MCP and A2A traffic.
`guardrails.int_guard` (`ALTPROBE_INT_GUARD`) points to
`/etc/altprobe/int_guard.yaml`, shipped with `int-guard-baseline-v2.6`
(122 rules). Rules cover tool abuse, credential transfer, data exfiltration,
MCP method misuse and agent-to-agent calls, and produce OCSF 6003 evidence.
CRS covers generic SQL injection, XSS and path traversal.

### External guard

`guardrails.ext_guard` queues captured request and response bodies for asynchronous
inspection. The gateway continues handling traffic while the collector waits
for verdicts. Enable either or both providers:

- `guardrails.ext_guard.ollama` (`EXT_GUARD_OLLAMA_*`) supports a Qwen3Guard GGUF
  model and the formats `qwen3guard`, `json` and `binary_verdict`.
- `guardrails.ext_guard.nemo` (`EXT_GUARD_NEMO_*`) uses a NeMo Guardrails API server
  (`/v1/chat/completions` with `guardrails.config_id`), where a `Safe` verdict
  requires a completed input rail reported by NeMo. Missing rail evidence or an
  incomplete answer produces `invalid_verdict`; an explicit block remains
  `Unsafe`.

Each provider has its own queue and timeout. With both enabled, both receive
the captured body within their configured limits and each publishes an OCSF
6003 assessment. For each captured request or response the correlator keeps one
scoring slot: the first unsafe result is scored, and a later verdict with a
stronger classification (Jailbreak) replaces that evidence instead of adding a
second observation for the same capture. A full queue drops jobs for that
provider and logs saturation. The default `queue_size` is 128.
Route the collector's outbound guard calls outside gateway telemetry capture.

PII policy runs in ctrlprobe. A NeMo block is reported with the category named
by the rail that stopped the request; a rail that names no category leaves the
verdict `Unsafe` without a classification claim. Altprobe drops PII categories
returned by Ollama, and a PII-only assessment contributes zero to correlation.
Ready-made Presidio verdicts from ctrlprobe can still be forwarded as findings.

## Screenshots

| AI/MCP signals |
|---|
| ![AI/MCP signals](img/mcp_signals.png) |

![Network flows coverage](img/network_flows.png)

The current Network Activity dashboard groups flows and TLS under class 4001.
See the [OpenSearch assets](connectors/opensearch/README.md) for setup.

## Install the release

The collector is distributed as `altprobe_1.0.2_amd64.deb` in the
[v1.0.2 GitHub release](https://github.com/olegzhr/altprobe/releases/tag/v1.0.2).
Asset names are stable, so a plain download URL always works; verify the file
against `SHA256SUMS` before installing:

```bash
base=https://github.com/olegzhr/altprobe/releases/download/v1.0.2
curl -fsSLO "$base/altprobe_1.0.2_amd64.deb"
curl -fsSLO "$base/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing
sudo apt-get install -y ./altprobe_1.0.2_amd64.deb
```

When upgrading an installation with a customized `/etc/altprobe/altprobe.yaml`,
dpkg can keep that file. Before starting the updated collector, rename
`sinks.af_*` to `sinks.alertflex_*` and `sinks.os_*` to `sinks.opensearch_*`,
keeping the configured values. For example, `af_url` becomes `alertflex_url`
and `os_types` becomes `opensearch_types`. In environment mode, rename the
`SINKS_AF_*` and `SINKS_OS_*` variables to `SINKS_ALERTFLEX_*` and
`SINKS_OPENSEARCH_*`, respectively. Use `SINKS_ALERTFLEX_INCIDENT_URL` for a
separate Incident API base. Altprobe reports obsolete sink names at startup.

The same files can be fetched through the helper, which verifies every asset and
writes the digest into the image receipt:

```bash
python3 labs/common/altprobe/release_metadata.py \
  --base-url https://github.com/olegzhr/altprobe/releases/download \
  --version 1.0.2 --download-dir .
```

The container image is built from the same verified package:

```bash
digest=$(python3 labs/common/altprobe/release_metadata.py --base-url "$base" \
  --version 1.0.2 --print-package-sha256)
docker build -f docker/Dockerfile --build-arg ALTPROBE_PACKAGE_SHA256="$digest" -t altprobe:release .
```

Both the image and every lab record the release package digest and the installed
binary digest in `/usr/local/share/altprobe/release-receipt.json`.

## Configuration

See the `altprobe.yaml` shipped in the release package (installed as
`/etc/altprobe/altprobe.yaml`). Container/environment mode
uses the existing `ALTPROBE_*`, `SOURCES_*`, `SINKS_*` and trace settings.





### Runtime identity and policy evidence

Use [log-shipper](connectors/log-shipper/README.md) with Redis or a local
file per sensor. Only file readers inherit dedicated host defaults.
OpenShell 4001 denials require an attributed agent and timestamp.
Falco coding_agent events require an explicit verdict for a policy decision.

SOURCES_SURICATA_DIRECT_AI_PATHS accepts comma-separated tuples of
consumer|client_ip|provider_ip|lowercase_sni such as
42|192.0.2.7|198.51.100.8|ai.example.org. Configure only known direct
paths that violate local routing requirements. Exclude approved proxies.
An exact TLS match indicates suspected bypass, not confirmed delivery.
Missing gateway events alone never trigger this detector.
