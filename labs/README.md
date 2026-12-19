# Labs

Product positioning: **Inventory, Monitoring & Control for AI, API and MCP**.


## Status as of 2026-12-19

- The OpenShell identity map uses the object format
  `{sandbox_uuid: {consumer_id, sandbox_name}}`; `lab_openshell_two_vm`
  uses it, while `lab_openshell` with a single sandbox sets `consumer_id`
  directly.
- `policy-shipper` is a separate process: OpenShell network policy is delivered
  into the sandbox, while Prempti policy is delivered only to the local host.
  OpenShell + Prempti inside one sandbox is outside the MVP;
  `lab_openshell_claude` remains an experimental telemetry lab and is not an
  MVP policy-delivery path.
- Labs were not run.


Eleven labs with three gateway stacks, six source/integration scenarios, and
two OpenShell microVM experiments for Altprobe and OpenSearch.

| Lab | Focus | Native OTEL |
|---|---|---|
| [`lab_apisix`](lab_apisix/README.md) | APISIX gateway, prebuilt WAF and MCP/AI traffic | HTTP/protobuf |
| [`lab_agent_router`](lab_agent_router/README.md) | Envoy telemetry for Agent Router with a local demo route | gRPC |
| [`lab_nemo`](lab_nemo/README.md) | NeMo Guardrails with LangChain and APISIX | No |
| [`lab_suricata`](lab_suricata/README.md) | Suricata DNS/TLS/HTTP/flows/IDS alerts -> Redis -> Altprobe | No |
| [`lab_openshell`](lab_openshell/README.md) | NVIDIA OpenShell microVM native telemetry, or a labelled pipeline simulator | No |
| [`lab_openshell_claude`](lab_openshell_claude/README.md) | Experimental: real Claude Code, Prempti and Falco inside an OpenShell microVM (not an MVP policy path) | No |
| [`lab_openshell_two_vm`](lab_openshell_two_vm/README.md) | Two OpenShell microVMs with native supervisor OCSF and UUID identity map | No |
| [`lab_prempti_claude`](lab_prempti_claude/README.md) | Claude Code with a local mock model, Prempti and Falco events in OpenSearch | No |
| [`lab_prempti_langchain`](lab_prempti_langchain/README.md) | LangChain callbacks and URL guardrails through Prempti and Falco into OCSF | No |

Each lab uses real integration components with local provider mocks where needed.
OpenShell native, Claude and two-VM modes additionally need the external gateway,
VM driver setup and KVM. Run one lab at a time: source and gateway stacks reuse
the shared OpenShell gateway and host resources, including OpenSearch and
Dashboards.

Identity provisioning is described separately in
[identity provisioning](IDENTITY-PROVISIONING.md): per-sandbox
`consumer_id` mapping for OpenShell and one-pod/one-agent + Suricata sidecar
for Suricata.

## Alertflex control-plane compatibility

Use the APISIX `test-labs/lab_auth_pii` and `test-labs/lab_mvp_e2e` stacks in
the Alertflex workspace as the reference. A gateway qualifies when a live
test on a native AI route verifies the full request path:

1. Alertflex issues a separate Virtual API Key (`afk_…`) for each Consumer.
   The gateway calls ctrlprobe, applies the Alertflex policy verdict, and
   attributes the request to the verified Consumer.
2. The gateway replaces the client credential with its configured server-side
   provider key. Requests from two allowed Consumers reach the same LLM
   provider with that shared key. Provider-side receipts verify the credential
   exchange. Exported telemetry identifies each Consumer and omits both secrets.
3. Missing, invalid and revoked Virtual API Keys are denied before the provider
   receives a request. Rotation invalidates the old key and keeps the Consumer
   identity. A valid key still requires permission to use the AI route.

| Gateway | Standalone Altprobe telemetry lab | Optional Alertflex verification |
|---|---|---|
| APISIX | [APISIX 3.13.0](lab_apisix/README.md) with `ai-proxy`, Redis logs and OTLP traces. | Workspace reference in `test-labs/lab_auth_pii` and `test-labs/lab_mvp_e2e`. |
| [Agent Router](https://theagentrouter.ai/) | [Envoy telemetry fixture](lab_agent_router/README.md) with a static demo route, file logs and OTLP traces. | `test-labs/lab_agent_router` exercises the native AI route and Virtual API Key lifecycle with the Kubernetes control plane. |

The autonomous labs above exercise Altprobe's collection and SIEM exports.
Alertflex verification runs in the separate workspace stacks named in the table.

## Altprobe image

The shared lab image installs the published Altprobe release package
(`altprobe_1.0.2_amd64.deb`) with the shared
[`common/altprobe/Dockerfile`](common/altprobe/Dockerfile) and verifies it against
the release `SHA256SUMS`. The Prempti runners verify the release receipt and the
running binary before and after the workload. Gateway labs enable OWASP CRS;
`lab_suricata`, `lab_openshell` and `lab_nemo` install without it.

The image contains the configuration shipped in the release package and records
the package and binary digests in
`/usr/local/share/altprobe/release-receipt.json`. Lab-specific settings are
passed as `ALTPROBE_*`, `SOURCES_*` and `SINKS_*` environment variables in each
compose file.

The image downloads the package during the build. Docker caches that layer, so
after a release is republished rebuild the image without cache
(`docker build --no-cache -f labs/common/altprobe/Dockerfile ...`), otherwise the
previous package is reused and the build fails the schema check with a clear
message.

## Content-check profiles

The gateway labs do not create Alertflex profiles themselves. Profile-aware behavior — per-provider inspection directions, an
`internal.enabled=false` stage, `degraded` on detector errors and `proxy_mode`
in metrics — is covered by the workspace labs
[`test-labs/lab_profiles_pipeline`](../../test-labs/lab_profiles_pipeline/README-RU.md)
and [`test-labs/lab_policy_contract`](../../test-labs/lab_policy_contract/README-RU.md).
When a lab enables detectors, `SOURCES_PROXY_MODE=multi` is the only mode that
makes the probe eligible for Consumer queues in Alertflex.

## Lab security

These stacks are for local evaluation, not for shared or production hosts:

- published ports bind `127.0.0.1` only; nothing is exposed to the network;
- OpenSearch runs with its security plugin disabled (`DISABLE_SECURITY_PLUGIN`),
  and the shipped credentials (`SINKS_OPENSEARCH_PWD: admin`, `ALERTFLEX_KEY`) are lab
  placeholders, not secrets;
- `lab_suricata` runs Suricata `privileged` on `network_mode: host` to capture
  the lab bridge;
- `lab_openshell` native mode runs the OpenShell gateway and VM driver on the
  Linux/WSL host with the `vm` compute driver (libkrun + KVM), starts microVMs,
  and needs read/write `/dev/kvm`. Its state directory must be on a Linux
  filesystem and is not inside the checkout by default;
- `lab_prempti_claude` and `lab_prempti_langchain` mount cached agent/tool
  binaries read-only and run the workload with `network_mode: none`;
- `lab_openshell_claude` runs Claude Code, Prempti and Falco with a loopback
  mock model inside one OpenShell microVM and exports the finalized evidence
  over the OpenShell control channel;
- `lab_openshell_two_vm` runs two microVMs from the base Python image and makes
  direct HTTP requests to a host target through the OpenShell supervisor. The
  lab uses the supervisor's native `device.container.uid` and a shipper
  `identity_map` for Consumers 44/45; it has no Suricata and no egress proxy.

Run these labs only on a disposable machine or lab VM. Replace every placeholder
credential before reusing a stack for anything but a local demo.

## Start

```bash
cd labs/lab_apisix
docker compose up -d --build --wait --wait-timeout 900
```

- Gateway: `http://localhost:9080`
- OpenSearch: `http://localhost:9200`
- Dashboards: `http://localhost:5601/app/dashboards`
- OTEL traces: `http://localhost:5601/app/dashboards#/view/altprobe-otel-traces`

The first run pulls the images, downloads the release package and builds the lab
gateway and mock; it can take several minutes.

## Test

```bash
cd labs/tests
python3 -m pip install -r requirements.txt
LAB_GATEWAY=apisix LAB_INDEX_WAIT=60 python3 run_tests.py
```

Use the lab's gateway name for `LAB_GATEWAY`: `apisix` or `agent_router`. The
name selects the lab's host name, its native trace service name and its log
transport. See [`tests/README.md`](tests/README.md) for categories and
settings. `lab_suricata`, `lab_openshell` and `lab_nemo` contain
their own verification scripts; the Prempti labs and the two OpenShell
agent/multi-sandbox labs (`lab_openshell_claude`, `lab_openshell_two_vm`) have
their own runners.

Every gateway lab receives **both** channels: the gateway log stream through the
log-based `altprobe`, and native OTLP traces through a separate `altprobe-otel`
container, because `TRACE_MODE=internal` and `TRACE_MODE=external` are mutually
exclusive. The OTLP receiver listens on loopback in the gateway network
namespace and preserves native trace, span and parent IDs. Source labs
(`lab_nemo`, `lab_suricata`, `lab_openshell`, `lab_openshell_claude`,
`lab_openshell_two_vm`, `lab_prempti_claude`, `lab_prempti_langchain`) do not run
an OTLP receiver.

## Refresh assets

```bash
docker compose run --rm opensearch-init
docker compose run --rm opensearch-dashboards-init
```

See [`ids/README.md`](ids/README.md) for the optional Suricata replay overlay.

## Source labs and fresh evidence

From the repository root:

```bash
python3 labs/run_source_lab.py nemo start   # or suricata
python3 labs/run_source_lab.py nemo test
python3 labs/run_source_lab.py nemo stop
```

The OpenShell native lab also requires `/dev/kvm` and a Linux-filesystem VM
state directory; see its [README](lab_openshell/README.md). The agent and
multi-sandbox experiments have their own [Claude](lab_openshell_claude/README.md)
and [two-VM](lab_openshell_two_vm/README.md) runners.

`start` builds before running and preserves all existing data volumes. The
generated Compose override and run receipt live under the selected lab's
`.local/`. Tests validate the current source/config/image/binary provenance,
container start times and run-specific evidence; a receipt older than 24 hours
or a restarted/rebuilt container requires a new `start`. A manual `compose up`
remains useful for diagnosis but does not create a valid test receipt.

NeMo checks safe delivery, jailbreak refusal, absence of jailbreak calls to the
mock and current OCSF assessments. `lab_suricata` checks TLS, DNS, flows, HTTP and IDS alerts
through the shared shipper. The OpenShell native verifier scopes its checks to
the sandbox, collector binary and host/guest kernel recorded by the workload
run.

OpenShell follows its own [bootstrap instructions](lab_openshell/README.md).
Its indexed-data verifier is tied to the sandbox and collector recorded by the
workload run, but it does not establish the provenance of the OpenShell
gateway/driver binaries used for that run. Source-unit regressions separately
exercise allowed/denied network extraction.

`stop`/plain `docker compose down` retain indexed data, Claude home and PKI.
Existing results are never treated as proof of a new image.
