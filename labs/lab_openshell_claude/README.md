# Claude Code + Prempti + Falco inside an OpenShell microVM


> **MVP scope:** OpenShell + Prempti inside the sandbox is not part of the MVP
> product policy path. The `policy-shipper` delivers OpenShell network policy to
> sandboxes and Prempti policy to the local host only; this lab remains an
> experimental telemetry/integration lab and is not a supported MVP delivery
> target for Prempti policy.


This lab runs real Claude Code, Prempti and the Falco `coding_agent` sensor in a
single OpenShell `vm` sandbox. It verifies the complete path from a Claude Code
`Read` tool event inside the microVM to an OCSF 2004 finding in OpenSearch.

OpenShell 0.1.9's VM driver runs each sandbox in a libkrun microVM. The guest
has no network interface; this lab needs only loopback inside the VM for its
deterministic model stub. The OpenShell supervisor and host-side Altprobe stay
outside the VM.

## Architecture

```text
OpenShell 0.1.9 gateway (host, compute_driver = "vm")
  └─ microVM sandbox (guest kernel, /sandbox workspace)
       ├─ Claude Code 2.1.316
       ├─ Prempti 0.2.1 daemon and hook
       ├─ Falco 0.43.0 coding_agent sensor (started by Prempti)
       └─ mock Anthropic API on 127.0.0.1
            │ Falco JSONL is finalized under /sandbox/evidence
            ▼
  OpenShell control channel (`sandbox download`)
       ▼
host evidence/falco.log
       ▼
Altprobe 1.0.2 Falco file source (starts before the VM and tails the file)
       ▼
OpenSearch 2004 Detection Finding
```

The model is a deterministic loopback stub. It requests one `Read` of a
synthetic file; no external Anthropic service is contacted. The Falco sensor is
the userspace `coding_agent` Falco bundled with Prempti, so this lab does not
require a kernel driver or host syscall tracing inside the guest.

The evidence export is a lab mechanism: the runner downloads the finalized
guest evidence over the OpenShell control channel and appends it to the host
file that Altprobe is tailing. It is not an in-guest production log shipper.

## Requirements

- Linux x86-64 or WSL 2 with read/write access to `/dev/kvm`.
- Docker Engine and Docker Compose v2 on the same Linux host.
- OpenShell CLI 0.1.9. The shared VM gateway is the same one used by
  [lab_openshell](../lab_openshell/README.md); `run.py` starts it through the
  sibling `lab_openshell/openshell/run_gateway.sh` when it is not ready.
- The OpenShell gateway's default VM state directory must be on a Linux
  filesystem (`~/.local/state/alertflex-openshell-lab/vm`).
- Python 3.12 or newer, Docker, and network access for the first artifact
  download.
- The local `python:3.12-slim` and `opensearchproject/opensearch:2.19.1`
  images.

The Altprobe container is built from `labs/common/altprobe/Dockerfile`, which
installs the published `v1.0.2` release package and verifies its receipt.

## Prepare the agent artifacts

From this directory:

```bash
python3 -B prepare.py
```

This downloads the pinned Linux binaries into the shared
`altprobe/.local/lab-prempti/downloads/` cache and verifies their SHA-256/SHA-512
digests. Claude Code is a 314 MB executable; the image build takes a few
minutes the first time. Subsequent runs reuse the image and Altprobe image when
their inputs are unchanged.

## Run

From this directory on Linux or WSL:

```bash
python3 -B run.py
```

The runner:

1. Builds the sandbox image from the pinned Claude Code and Prempti artifacts
   and starts the local VM gateway if needed.
2. Starts OpenSearch and Altprobe, then creates an empty host `falco.log` that
   Altprobe is allowed to tail.
3. Creates a fresh OpenShell microVM sandbox and runs the workload inside it.
4. Downloads the guest evidence and appends the Falco log to the host source.
5. Verifies the guest kernel, versions, hook, mock confirmation, Falco Read
   event, OCSF 2004 finding and Altprobe release receipt.
6. Deletes the sandbox and stops the Compose services, keeping the OpenSearch
   volume and the run evidence.

Useful options:

```bash
python3 -B run.py --no-build     # use the existing sandbox and Altprobe images
python3 -B run.py --rebuild      # rebuild the Claude Code sandbox image
python3 -B run.py --keep-sandbox # keep the microVM for inspection
```

## Result

The verified run is `20261216-215653-5e316b` (sandbox `cl-e94f7126`,
UUID `7f5a52d6-775f-4ee3-8fc3-52b7efd81ee3`):

- guest kernel `6.12.109`, host kernel `6.18.58.1-microsoft-standard-WSL2`;
- Claude Code `2.1.316`, Prempti `premptictl 0.2.1`, Falco `0.43.0`;
- Prempti registered the `claude-interceptor` hook;
- the mock model confirmed the `Read` result;
- Falco emitted a `coding_agent` `Read` alert with the Claude session and
  `/sandbox/workspace/lab-prempti-<run>.txt`;
- Altprobe produced OCSF 2004 with Consumer `42` and the original Falco fields
  and message.

[run.json](../../.local/openshell-claude/runs/20261216-215653-5e316b/run.json) ·
[evidence](../../.local/openshell-claude/runs/20261216-215653-5e316b/evidence) ·
[OpenSearch finding](../../.local/openshell-claude/runs/20261216-215653-5e316b/evidence/opensearch-finding.json)

The product source/README cleanup is a separate uncommitted change and was not
part of this release verification.

## Boundaries

- This lab proves Claude Code, Prempti and Falco run inside the microVM and
  that their evidence reaches Altprobe. It is not a production forwarding
  design for guest logs.
- The Falco sensor is Prempti's `coding_agent` userspace sensor. It does not
  observe kernel syscalls; kernel-level Falco and host-level Suricata are
  outside this lab.
- It does not prove multi-sandbox network attribution. See
  [lab_openshell_two_vm](../lab_openshell_two_vm/README.md) for the separate
  native two-sandbox supervisor-identity lab.
