<div align="center">

# Altprobe

![License](https://img.shields.io/badge/Apache-2.0-brightgreen)
![AI Assisted](https://img.shields.io/badge/AI-Assisted-blueviolet)
![Live Labs](https://img.shields.io/badge/Live-Labs-blue)


</div>

Altprobe is a free open-source collector and correlator for AI, MCP, REST API, and gateway traffic. It collects events from AI gateways, normalizes them into OCSF, and sends these events to OCSF-compatible SIEMs. Additionally, it can work as an OTEL traces collector and an ingester of SBOM and vulnerability scan results (CycloneDX). The optional Alertflex integration adds MCP/API inventory, incidents, Alertflex-triggered traces, and access management.

## Monitoring architecture
Altprobe combines gateway, network, sandbox and application telemetry. Collection runs through two independent planes that converge on a single message bus (Redis) and are consumed by the Altprobe collector/correlator:

- **In-band** — the AI/API Gateway with an internal Log Plugin captures HTTP request/response and ships events to Redis.
- **Out-of-band** — the OpenShell Sandbox (isolated runtime for the AI Agent) and Suricata IDS ship logs through a Python **Shipper** module into Redis.

```mermaid
flowchart LR
    AGENT["🤖 AI Agent"]

    subgraph INBAND["🌐 In-band monitoring"]
        direction TB
        subgraph GWNODE["AI/API Gateway"]
            direction TB
            GW["Gateway core"]
            PLUG["Log Plugin<br/>(internal, HTTP request/response)"]
            GW -->|internal callback| PLUG
        end
        LLM["LLM"]
        MCP["MCP"]
        GW <-->|requests| LLM
        GW <-->|requests| MCP
    end

    subgraph OUTBAND["🔍 Out-band monitoring"]
        direction TB
        SBX["OpenShell Sandbox<br/>(isolated runtime)"]
        SUR["Suricata IDS"]
        SHIP["Shipper<br/>(Python module)"]
        SUR -->|logs| SHIP
        SBX -->|logs| SHIP
    end

    subgraph CORE["⚙️ Processing"]
        direction TB
        REDIS[("Redis<br/>(message bus)")]
        A["Altprobe<br/>Collector / Correlator"]
    end

    SIEM["📊 SIEM<br/>(OCSF)"]

    AGENT -->|requests| GW
    AGENT -.->|runs in| SBX

    PLUG -->|events| REDIS
    SHIP -->|events| REDIS

    REDIS -->|read| A

    A -->|OCSF| SIEM

    classDef agent fill:#fce4ec,stroke:#ad1457,color:#880e4f
    classDef gateway fill:#ede7f6,stroke:#4527a0,color:#311b92
    classDef inband fill:#f3e5f5,stroke:#6a1b9a,color:#4a148c
    classDef outband fill:#e3f2fd,stroke:#1565c0,color:#0d47a1
    classDef bus fill:#ffebee,stroke:#c62828,color:#b71c1c
    classDef core fill:#fff3e0,stroke:#ef6c00,color:#e65100
    classDef sink fill:#e8f5e9,stroke:#2e7d32,color:#1b5e20

    class AGENT agent
    class GW,PLUG gateway
    class LLM,MCP inband
    class SBX,SUR,SHIP outband
    class REDIS bus
    class A core
    class SIEM sink
```

## Data flow overview
The architecture above shows the collection planes; this view details which sources feed Altprobe, what OCSF classes they produce, and where they are delivered. The Ollama / NeMo Guardrails verdict loop and the Alertflex inventory path are shown here as well.

```mermaid
flowchart LR
    G[AI/API Gateway] -->|HTTP log records| A
    N[Suricata IDS] -->|network events| A
    H[OpenShell Sandbox] -->|system events| A
    OTLP[OpenTelemetry] -->|OTLP traces| A
    SBOM[SBOM Pipeline] -->|CycloneDX| A
    A[Altprobe collector / correlator] -->|Captured LLM content| L[Ollama / NVIDIA NeMo Guardrails]
    L -->|Asynchronous verdicts| A
    A -->|OCSF| O[OpenSearch / Splunk / Graylog]
    A -->|Inventory| C[Alertflex]
```

| Capability | What Altprobe observes |
|---|---|
| AI gateway traffic | APISIX, Envoy/Agent Router, Kong, Traefik and Higress request/response metadata, HTTP activity, MCP profile |
| MCP and A2A actions | Tool calls, agent-to-agent calls, credential and data-transfer patterns through the internal guard |
| LLM content | Captured request and response bodies assessed asynchronously by the enabled Ollama and NeMo Guardrails providers, with verdicts recorded as OCSF 6003 evidence |
| Model provider egress | Suricata with IDS rules flags direct connections to unknown LLM providers outside the AI Gateway — DNS, TLS SNI, HTTP host and flow evidence, including traffic that bypasses the gateway |
| Agent sandbox | Native OCSF events for process activity, application lifecycle, authentication and policy outcomes, when emitted by the sandbox or workload |
| Agent supply chain | Trivy CycloneDX results as OCSF 2002 vulnerability findings per image and asset |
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

Altprobe exports both out-of-band sources directly to the SIEM. The in-band
correlator processes HTTP and its application-layer detection signals. When a
Suricata IDS alert includes an HTTP observation, that observation can enter the
HTTP inspection pipeline.

The shared shipper requires the provisioned numeric Alertflex Consumer ID for
out-of-band attribution. APISIX logs the authenticated Consumer ID when its
authentication integration supplies one, together with the request start time
and listener address. For setup and the limits of identity matching, see the
[provisioning guide](labs/IDENTITY-PROVISIONING.md).

[Suricata lab](labs/lab_suricata/README.md) · [OpenShell lab](labs/lab_openshell/README.md)

## Sources and SIEM destinations

Altprobe normalizes security events to OCSF 1.8.0 and exports traces as
OTLP/JSON. OpenSearch, Splunk and Graylog can each select their own OCSF,
HTTP and OTEL streams with `*_types`. The optional Alertflex integration
receives inventory, incidents and triggered traces.

| Source | Input | OCSF 1.8.0 output | OpenSearch | Splunk HEC | Graylog GELF | Alertflex | Lab |
|---|---|---|---|---|---|---|---|
| APISIX, Kong, Traefik, Envoy, Higress | Gateway logs, file or Redis list (`proxy_log` / `proxy_redis`) | 4002 HTTP Activity | yes | yes | yes | incidents | `lab_apisix`, `lab_kong`, `lab_traefik`, `lab_envoy`, `lab_higress` |
| Prebuilt WAF (ModSecurity + OWASP CRS) | CRS verdicts for proxied requests and responses | 2004 Detection Finding | yes | yes | yes | incidents | gateway labs |
| Internal guard (MCP/A2A semantics) | Parsed request metadata and bodies | 6003 API Activity | yes | yes | yes | incidents | gateway labs |
| In-band correlator | HTTP, MCP and API events with application-layer detection signals | 6003 API Activity | yes | yes | yes | incidents | gateway labs |
| Suricata | EVE JSON, file or Redis (`suricata_log` / `suricata_redis`) | 4003 DNS, 4001 network/TLS/flows, 4002 HTTP, 2004 alerts | yes | yes | yes | incidents | `lab_suricata` |
| OpenShell | Native supervisor OCSF-JSON, file or Redis | original OCSF classes (4001, 4002, 4007, 2004, 3002, …) | yes | yes | yes | — | `lab_openshell` native mode |
| OpenShell simulator | Hand-built OCSF fixture (`unmapped.synthetic=true`) | 0, 1007, 2004, 3002, 4001, 4002, 4007, 5019, 6002, 6003 | yes | yes | yes | — | `lab_openshell` simulator mode |
| Trivy SBOM | CycloneDX scan output | 2002 Vulnerability Finding | yes | yes | yes | incidents | `lab_sbom` |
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
(`altprobe:reader:{<list key>}`). Assignment lives in Alertflex
(`agents.probe_name`, API `PUT /api/v1/inventory/{asset}/probe-assignment`).
`single` keeps the legacy literal list.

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
consumer and asset identity, API Guard MCP/A2A findings, CRS findings, SBOM
findings and traces. Set `sinks.alertflex_url` and `alertflex_key` to send inventory and API
counters, and enable `sinks.alertflex.incident_enabled` to export HIGH/CRITICAL
findings as Alertflex incidents. Everything else can stay in your SIEM — both
paths work independently.

MCP drift is evaluated twice: the catalogue change itself is reported when a
list response differs from the Alertflex baseline, and a call to an object whose
entry was created or changed within `correlator.mcp_drift_window_sec`
(default 1800 seconds, `0` disables) adds `signals.mcp_drift_context`. The
marker is published as `unmapped.mcp_drift_context` with the object and the age
of the change.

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

| AI/MCP signals | Vulnerability findings |
|---|---|
| ![AI/MCP signals](img/mcp_signals.png) | ![Vulnerability findings](img/vulnr_findings.png) |

![MITRE ATLAS coverage](img/mitre_atlas.png)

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

## Labs

All labs have Docker Compose stacks under [`labs/`](labs/README.md).
Every lab installs the published Altprobe release package through
[`labs/common/altprobe/Dockerfile`](labs/common/altprobe/Dockerfile) and verifies it
against the release `SHA256SUMS`.
Use an artifact built from the same configuration schema as the lab Compose files.

| Lab | Focus |
|---|---|
| [`lab_apisix`](labs/lab_apisix/README.md) | APISIX gateway telemetry and the prebuilt WAF |
| [`lab_envoy`](labs/lab_envoy/README.md) | Envoy AI Gateway |
| [`lab_higress`](labs/lab_higress/README.md) | Higress gateway |
| [`lab_kong`](labs/lab_kong/README.md) | Kong OSS |
| [`lab_traefik`](labs/lab_traefik/README.md) | Traefik |
| [`lab_nemo`](labs/lab_nemo/README.md) | NeMo Guardrails with LangChain, APISIX and a mock LLM |
| [`lab_sbom`](labs/lab_sbom/README.md) | Trivy SBOM and OCSF vulnerability findings |
| [`lab_suricata`](labs/lab_suricata/README.md) | Suricata TLS, DNS, flow, HTTP and detection findings |
| [`lab_openshell`](labs/lab_openshell/README.md) | NVIDIA OpenShell OCSF telemetry |

## Configuration

See the `altprobe.yaml` shipped in the release package (installed as
`/etc/altprobe/altprobe.yaml`). Container/environment mode
uses the existing `ALTPROBE_*`, `SOURCES_*`, `SINKS_*` and trace settings.


