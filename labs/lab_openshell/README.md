# OpenShell → Altprobe → OpenSearch lab

Two explicit modes; they must not be confused:

| Mode | Source | What it proves | Test |
|---|---|---|---|
| **native** | real OpenShell gateway + sandbox, supervisor `OCSF-JSON` stderr | runtime telemetry and policy enforcement from OpenShell | `verify_openshell.py --mode native` |
| **simulator** | hand-built OCSF fixture in `openshell/client.py` | shipper → Redis → Altprobe → OpenSearch transport only | `verify_openshell.py --mode simulator` |

The simulator is **not** evidence of native telemetry or policy enforcement.
Every simulator record carries `unmapped.synthetic=true` and the
`Altprobe OpenShell Simulator` product identity.

## Native architecture

```text
OpenShell gateway
  └─ ai-client sandbox (workload.py)
        ├─ allowed: http://apisix:9080/... (policy rule)
        └─ denied:  https://blocked.example/ (default deny)
              │
              ▼
OpenShell supervisor stderr: OCSF-JSON {...}
              │  openshell/collect.sh
              ▼
openshell-logs/ocsf.jsonl → shipper → Redis → Altprobe → OpenSearch
```

Native records are produced by the supervisor, not by the workload. The
supervisor exposes them on stderr after `ocsf_json_enabled=true`; its JSONL
file lives in the supervisor filesystem and is not readable through
`openshell sandbox exec`.

## Identity and provisioning

For Alertflex-backed attribution, provision each sandbox with its own
`agents.rec_id` and give the workload its API key for proxy authentication.
This standalone lab uses fixture Consumer ID `42` for its dedicated shipper
source. See the [identity provisioning guide](../IDENTITY-PROVISIONING.md)
for shared collectors and real Consumer mappings.

## Requirements

- Linux or WSL2 with kernel **6.2+** (OpenShell needs Landlock ABI v3; check
  with the probe in `labs/lab_openshell` or `uname -r`)
- Docker Engine or Docker Desktop with WSL integration
- OpenShell CLI 0.1.9 (`openshell` on `PATH`), with compatible gateway and
  supervisor images. Set image references with `OPENSHELL_GATEWAY_IMAGE`
  and `OPENSHELL_SUPERVISOR_IMAGE` to pin the versions used in a run.

Check:

```bash
uname -r
docker version
openshell --version
```

## Start native

From this directory:

```bash
# 1. OpenSearch, APISIX, mock, Redis, Altprobe, shipper
docker compose up -d

# 2. Real OpenShell gateway (mTLS, 127.0.0.1:8080); polls readiness
./openshell/run_gateway.sh

# 3. Build the workload image, create the sandbox, apply the APISIX policy,
#    run the allowed/denied requests, collect supervisor OCSF-JSON, ship it
./openshell/run_agent.sh

# 4. Verify native evidence (real deny, no synthetic marker, fresh records)
python tests/verify_openshell.py --mode native
```

`run_gateway.sh` reuses the `altprobe-openshell-lab` gateway. It keeps
generated PKI under `.local/` and state in the `altprobe-openshell-lab-state`
volume, and enables supervisor JSON export. If port 8080 is in use, choose
`OPENSHELL_PORT` before creating the lab gateway. Set `OPENSHELL_GATEWAY`
for the workload script to use an existing JSON-enabled gateway.

The workload creates a fresh sandbox and records its UUID, time window and
the collector SHA-256 in `.local/native-run.json`. Set
`OPENSHELL_RUN_RECEIPT` or pass `--receipt` to verify a specific run.

## Start simulator

```bash
docker compose --profile simulator up -d --build
python tests/verify_openshell.py --mode simulator
```

The simulator container writes `/var/log/openshell/ocsf.jsonl`. The shipper
tails complete records and also reads files replaced by the native collector.
Use a separate `OPENSHELL_SPOOL_DIR` for an isolated run.

## Endpoints

| Endpoint | URL |
|---|---|
| OpenSearch | http://127.0.0.1:19200 |
| OpenSearch Dashboards | http://127.0.0.1:15601/app/dashboards |
| APISIX | http://127.0.0.1:19080 |
| mock model | http://127.0.0.1:18003 |
| OpenShell gateway | https://127.0.0.1:8080 |

## OCSF storage

Altprobe writes the class-specific `ocsf-1.8.0-*` indices:

- `4001-network_activity` — network allowed/denied (`action_id`, `status_detail`);
- `4002-http_activity` — HTTP from the sandbox and APISIX. Both use a string
  `http_request.url`. The native object and text message are preserved in
  `unmapped.openshell_url` and `unmapped.openshell_message`;
- `4007-ssh_activity` — SSH Activity (the supervisor SSH socket, not TLS);
- `3002-authentication`, `2004-detection_finding`, `5019-...`, `6002-...`,
  `6003-...`, `0-base_event` as emitted by OpenShell.

Do not expect TCP/TLS-like events in 4007; OpenShell's 4007 is its SSH server
on a Unix socket (`dst_endpoint.name=/run/openshell/ssh.sock`).

## Verification

Native:

```bash
python tests/verify_openshell.py --mode native
```

The verifier checks the sandbox and collector hash from the receipt. It
requires allowed and denied 4001 records, the native deny reason, session
metadata, a native 4002 in the same index as the APISIX request, and a 5019
record with a string revision ID.

OpenSearch applies updated templates when it creates an index. For an index
created with the old field types, see the
[OpenSearch migration notes](opensearch/README.md).

Simulator:

```bash
python tests/verify_openshell.py --mode simulator
```

Checks only that fixture records (with `unmapped.synthetic=true`) reached
OpenSearch. It must not be quoted as native evidence.

## Troubleshooting

**`Landlock ABI v3 or newer is required`**

Update WSL and restart it:

```powershell
wsl --update --web-download
wsl --shutdown
```

**`ControlSupervisorStartFailed` / supervisor cannot connect**

The supervisor connects to the gateway's listener on Docker host loopback.
`run_gateway.sh` uses the same port inside and outside the container and
waits for `openshell status`.

**No native events**

- confirm `ocsf_json_enabled=true` was applied;
- get `id` from `openshell sandbox get <name> --output json`;
- run `bash openshell/collect.sh <run-start-epoch> openshell-logs/ocsf.jsonl <sandbox-id>`;
- check the shipper logs after the collector replaces the spool;
- check the policy rule for `apisix:9080` was accepted.

## Files that must not be committed

```text
.local/                  generated certs, CLI, supervisor
openshell-logs/*.jsonl   runtime telemetry
results/                 test output
__pycache__/             Python caches
```

Never commit `openshell/tls/`; it contains private keys.

## Current source integration

This lab uses the shared shipper in native mode and direct supervisor stderr
collection in `openshell/collect.sh`. The runner passes the sandbox UUID and
start time of the run. The collector replaces the spool after collecting events
from the matching supervisor. The lab covers sandbox process/lifecycle,
authentication, network events and policy outcomes such as a denied connection.

The [NeMo](../lab_nemo/README.md), [SBOM](../lab_sbom/README.md) and
[Suricata](../lab_suricata/README.md) labs use a separate run-scoped runner.
OpenShell retains the external CLI/bootstrap workflow above. Preserve the local
PKI and generated gateway material. Stop the Compose services with plain
`docker compose down`; stop the external gateway separately when appropriate.
