# OpenShell → Altprobe → OpenSearch lab

Two explicit modes; they must not be confused:

| Mode | Source | What it proves | Test |
|---|---|---|---|
| **native** | real OpenShell gateway with the `vm` compute driver, microVM sandbox, supervisor `OCSF-JSON` stderr | runtime telemetry and policy enforcement from OpenShell on a VM-backed sandbox | `verify_openshell.py --mode native` |
| **simulator** | hand-built OCSF fixture in `openshell/client.py` | shipper → Redis → Altprobe → OpenSearch transport only | `verify_openshell.py --mode simulator` |

The simulator is **not** evidence of native telemetry or policy enforcement.
Every simulator record carries `unmapped.synthetic=true` and the
`Altprobe OpenShell Simulator` product identity.

## Native architecture

```text
OpenShell gateway (host process, compute_driver = "vm")
  ├─ openshell-driver-vm (libkrun + KVM, host process)
  │    └─ microVM sandbox (workload.py; no network interface)
  │         ├─ allowed: http://APISIX_IP:9080/... (policy rule)
  │         └─ denied:  https://blocked.example/ (default deny)
  └─ supervisor (host): policy, egress proxy, OCSF
       → <state_dir>/sandboxes/<sandbox-id>/supervisor.err.log
       → openshell/collect.sh → openshell-logs/ocsf.jsonl
       → shipper → Redis → Altprobe → OpenSearch
```

OpenShell's VM driver runs the supervisor on the host and the workload in a
libkrun microVM. The microVM has no network interface; the supervisor routes
all sandbox egress through the host. The driver captures the supervisor stderr
(including `OCSF-JSON` records after `ocsf_json_enabled=true`) in the sandbox
state directory. The lab uses the bundled `openshell-driver-vm` 0.1.9 release.

This is the minimal platform PoC: it keeps the existing LangChain/HTTP
workload to exercise allow/deny policy and native telemetry. Separate labs
extend it without changing this baseline:
[lab_openshell_claude](../lab_openshell_claude/README.md) places Claude Code,
Prempti and Falco inside one microVM, and
[lab_openshell_two_vm](../lab_openshell_two_vm/README.md) extends the baseline
to two microVMs with native supervisor identity.

## Network boundary

The VM driver's network model matters for correlation: a microVM has no TAP,
veth or source IP of its own. Host-level network sensors see the host
supervisor's egress, not a per-VM network identity. The current lab therefore
verifies OpenShell policy decisions, not Suricata attribution.

The separate [two-VM lab](../lab_openshell_two_vm/README.md) creates two
sandboxes and verifies that native OpenShell supervisor OCSF carries each
sandbox UUID independently. It has no guest NIC (the VM driver does not expose
one), no egress proxy and no Suricata; the target is a host HTTP endpoint and
the attribution comes from `device.container.uid` plus the shipper identity
map.

The existing [Suricata lab](../lab_suricata/README.md) remains the host-level
network sensor for the original traffic scenario. It is not wired into this
OpenShell lab.

A host `tcpdump` on the Compose bridge during the verified workload captured the
allowed APISIX connection as `172.18.0.1 -> 172.18.0.6:9080`. The source is the
host-side supervisor/bridge address, not a sandbox address. This confirms that
host egress is observable, and also demonstrates the sandbox-attribution limit
described above. The capture is in
[host-egress-capture.txt](.local/host-egress-capture.txt).

## Identity and provisioning

For Alertflex-backed attribution, provision each sandbox with its own
`agents.rec_id` and give the workload its API key for proxy authentication.
This standalone lab uses fixture Consumer ID `42` for its dedicated shipper
source. Native OpenShell events identify the sandbox with
`device.container.uid`; the verifier scopes every OCSF check to that UUID.
See the [identity provisioning guide](../IDENTITY-PROVISIONING.md) for shared
collectors and real Consumer mappings.

## Requirements

- Linux x86-64/aarch64 or WSL2 with KVM: the user needs read/write access to
  `/dev/kvm` (for example membership in the `kvm` group after signing in again).
- Docker Engine for local sandbox images and the Compose support services.
  The gateway itself is not a Docker-driver sandbox.
- Docker Compose v2+.
- OpenShell CLI 0.1.9 on `PATH` (the gateway and VM driver binaries are
  downloaded by `run_gateway.sh` from the verified `v0.1.9` release).
- `curl`, `tar`, `sha256sum`, `python3`; the VM driver's preflight also checks
  host tools `mke2fs`, `debugfs` and `e2fsck`.
- A Linux filesystem for the VM state directory. It defaults to
  `~/.local/state/alertflex-openshell-lab/vm`; `/mnt/c` cannot host the driver's
  Unix socket. The database defaults to
  `~/.local/state/alertflex-openshell-lab/openshell.db`.

Check:

```bash
uname -r
docker version
openshell --version
test -r /dev/kvm && test -w /dev/kvm && echo kvm-ok
```

## Start native

From this directory:

```bash
# 1. OpenSearch, APISIX, mock, Redis, Altprobe, shipper
docker compose up -d

# 2. Download the pinned OpenShell 0.1.9 gateway/VM driver, generate local
#    mTLS/JWT material, start the host gateway, register the CLI alias and
#    enable OCSF JSON globally
./openshell/run_gateway.sh

# 3. Build the workload image, create the microVM sandbox, apply the APISIX
#    policy, run the allowed/denied requests, collect supervisor OCSF-JSON
./openshell/run_agent.sh

# 4. Verify native evidence (real deny, microVM kernel, no synthetic marker)
python tests/verify_openshell.py --mode native
```

`run_gateway.sh` downloads the gateway and VM driver into
`.local/openshell-vm/release/0.1.9` after checking the release SHA-256 file.
It generates a local TLS, mTLS and sandbox-JWT bundle in
`.local/openshell-vm/tls`, starts the host gateway on `127.0.0.1:8080`, and
registers it with the CLI under the alias `altprobe-openshell-lab`. Set
`OPENSHELL_PORT`, `OPENSHELL_VERSION`, `OPENSHELL_GATEWAY_NAME`,
`OPENSHELL_VM_STATE_DIR` or `OPENSHELL_VM_DB` before the relevant gateway and
agent commands when overriding these defaults.

The gateway process, driver and VM state survive the shell where they were
started. Stop the gateway with:

```bash
./openshell/run_gateway.sh --stop
```

The VM state directory and its overlays are kept. The old Docker-driver gateway
container (if one exists from an earlier lab version) must be stopped first;
`run_gateway.sh` refuses to start on port 8080 while it is running.

The workload creates a fresh sandbox and records its UUID, time window,
host/guest kernel versions and the collector SHA-256 in `.local/native-run.json`.
Set `OPENSHELL_RUN_RECEIPT` or pass `--receipt` to verify a specific run.

## Start simulator

```bash
docker compose --profile simulator up -d --build
python tests/verify_openshell.py --mode simulator
```

The simulator container writes `/var/log/openshell/ocsf.jsonl`. The shipper
tails complete records and also reads files replaced by the native collector.
Use a separate `OPENSHELL_SPOOL_DIR` for an isolated run. The simulator never
starts the host gateway.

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
on a Unix socket (`dst_endpoint.name=/run/openshell/ssh.sock`). VM supervisor
records also carry `device.container.uid` (the sandbox UUID) and
`metadata.product` `OpenShell Sandbox Supervisor`.

## Verification

Native:

```bash
python tests/verify_openshell.py --mode native
```

The verifier checks the sandbox and collector hash from the receipt, requires
allowed and denied `4001` records, the native deny reason, session metadata, a
native `4002` in the same index as the APISIX request, a `5019` record with a
string revision ID, and a guest kernel different from the host kernel. That
last check distinguishes the VM driver from a container sharing the host
kernel.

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

**`missing: openshell CLI (0.1.9)`**

Install the OpenShell 0.1.9 CLI and make sure `~/.local/bin` is on `PATH`.
The lab script adds `~/.local/bin` before checking.

**`OpenShell microVM requires read/write access to /dev/kvm`**

Add the user to the KVM group on the Linux/WSL host, then sign in again:

```bash
sudo usermod -aG kvm "$USER"
```

**`VM state directory ... cannot bind a Unix socket`**

`OPENSHELL_VM_STATE_DIR` is on a filesystem without Unix sockets (usually
`/mnt/c`). Use a Linux path such as
`$HOME/.local/state/alertflex-openshell-lab/vm`. The default already does.

**Legacy gateway container**

The old native mode used `openshell-gateway-altprobe-openshell-lab` and port
8080. Stop it before starting the VM gateway; its Docker volume is preserved:

```bash
docker stop openshell-gateway-altprobe-openshell-lab
```

**Gateway does not become ready**

Read `.local/openshell-vm/gateway.log`. The gateway starts the VM driver from
the release directory; the driver's socket must be in the Linux-filesystem
state directory.

**No native events**

- confirm `ocsf_json_enabled=true` was applied globally;
- get the sandbox id from `openshell --gateway altprobe-openshell-lab sandbox get <name> --output json`;
- inspect `<state_dir>/sandboxes/<sandbox-id>/supervisor.err.log`;
- run `OPENSHELL_VM_STATE_DIR=<state_dir> bash openshell/collect.sh <run-start-epoch> openshell-logs/ocsf.jsonl <sandbox-id>`;
- check the shipper logs after the collector replaces the spool.
- check that the sandbox image contains `/usr/local/bin/python3.12`; the APISIX
  policy is attached to that binary.

## Files that must not be committed

```text
.local/                  release binaries, generated certs, run receipts
openshell-logs/*.jsonl   runtime telemetry
results/                 test output
__pycache__/             Python caches
```

Never commit `openshell/tls/` or `.local/openshell-vm/tls/`; they contain
private keys and JWT signing material. The VM state directory under
`~/.local/state/alertflex-openshell-lab` contains sandbox overlays, the gateway
database and supervisor logs; it is outside the checkout.

## Current source integration

This lab now uses the OpenShell VM compute driver for native mode. The payload
collector reads the host-side supervisor stderr log and writes the same
`openshell-logs/ocsf.jsonl` spool consumed by the shared shipper. The simulator
remains the transport-only fixture. The lab covers sandbox process/lifecycle,
authentication, network events and policy outcomes such as a denied connection.

The [NeMo](../lab_nemo/README.md) and
[Suricata](../lab_suricata/README.md) labs use a separate run-scoped runner.
OpenShell retains the external CLI/bootstrap workflow above. Preserve the local
PKI and generated gateway material. Stop the Compose services with plain
`docker compose down`; stop the host gateway with
`./openshell/run_gateway.sh --stop`.

The VM driver always uses `/sandbox` as the sandbox workspace. The workload
image therefore keeps an executable copy of `workload.py` at
`/usr/local/bin/workload.py`; `/app` alone is outside the default read-only
filesystem baseline.

## Result of 2026-12-16

**PASS**, native mode, `checks=8`. Sandbox `ai-1797454677-14922` (UUID
`8188f6da-1143-4596-bece-e4d64a1591cc`) ran guest kernel `6.12.109` under an
OpenShell 0.1.9 VM driver; the host kernel was
`6.18.58.1-microsoft-standard-WSL2`. The allowed APISIX call returned HTTP 200,
the blocked egress was denied, and the verifier found the native `4001`/`4002`/
`5019` records, the matching APISIX `4002`, and the Altprobe binary hash.

[report.json](results/openshell-native-20261216T205836Z/report.json) ·
[native-run.json](.local/native-run.json) ·
[host-egress-capture.txt](.local/host-egress-capture.txt)
