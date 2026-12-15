# Falco, gVisor and Altprobe

The lab exercises the real path from a gVisor file event to an OCSF
`2004 Detection Finding` record in OpenSearch. The Python workload runs without
network access and with UID 65534. It creates a file in `/tmp` and reads a
synthetic fixture from `/fixtures`. Both paths carry the run identifier.

## What the analyst can see

- **Workload activity.** `runsc` runs the workload inside gVisor. Falco observes
  file creation and opening inside that sandbox.
- **SIEM evidence.** The runner looks up the two OCSF findings in OpenSearch
  and checks the file paths against the current run. The same run records
  the Docker runtime that executed the workload.

```mermaid
flowchart LR
    Sandbox[gVisor sandbox] -->|runsc tracepoints| Falco
    Falco -->|JSONL file| Altprobe
    Altprobe -->|OCSF 2004| OpenSearch
```

The tested route uses `SOURCES_FALCO_LOG`. A deployment that ships the same
Falco JSON through Redis can use `SOURCES_FALCO_REDIS`. See the
[Claude Code lab](../lab_prempti_claude/README.md) for a coding agent's tool request and result.

## Verified combination

Ubuntu 22.04 in WSL 2, native Docker 29.1.3, Falco 0.43.0, gVisor
`release-20260302.0` and OpenSearch 2.19.1. Falco runs on the Linux host and the
workload runs through
`runsc-falco`. The lab uses a dedicated daemon with the socket
`/run/alertflex-falco-lab/docker.sock`, its own data directories and its own
containerd namespace. OpenSearch listens on a random `127.0.0.1` port.

On this host the full generated tracepoint set terminated Falco with
`Error: vector` when a regular Python container started, both with `20260126`
and with `20260302`. The lab configuration keeps `container/start` and the
`open`, `openat`, `creat` entry and exit events. Those events are enough for the
two rules. gVisor engine support is removed in the next Falco branch.
[gVisor and Falco integration](https://gvisor.dev/docs/tutorials/falco/) ·
[Falco 0.44.0 release](https://falco.org/blog/falco-0-44-0/)

## Run

Run the commands inside Ubuntu WSL or a compatible Linux x86-64 host with
systemd. Docker Compose v2+, Python 3.10+, Falco 0.43.x and a matching `runsc`
binary are required. OpenSearch needs `vm.max_map_count >= 262144`.

From this lab directory run the commands below. Point `RUNSC_BINARY` at the
installed `runsc` `20260302` binary.

```bash
sudo env RUNSC_BINARY=/path/to/runsc-20260302 bash setup-native-docker.sh
sudo python3 -B run.py
```

The dedicated Docker daemon must have `python:3.12-slim`, `ubuntu:22.04` and
`opensearchproject/opensearch:2.19.1` available. A cold Compose run pulls them.
If the images are already cached in Docker Desktop, move them between daemons
with `docker image save` and `docker image load`.
Use `--no-build` to run a prebuilt `altprobe-lab-falco-gvisor:local` image on the native
daemon. The runner still checks the binary and the current package digest. When
WSL cannot reach GitHub, pass the digest from the published `SHA256SUMS` through
`ALTPROBE_PACKAGE_SHA256`.

The [shared lab image](../common/altprobe/Dockerfile) installs Altprobe from
GitHub Release `v1.0.2`. The runner checks the installed binary SHA-256 against
the image's release receipt before and after the workload. It starts OpenSearch, waits
until Altprobe opens the event file, then starts Falco and finally the workload.
The verifier compares both source events and both OCSF records by path, rule,
process name, severity, Consumer and the preserved Falco fields.

Results are stored in `altprobe/.local/lab-falco/runs/<run-id>/`. `run.json`
records versions, checkout provenance, the Altprobe release receipt, the
actual workload runtime and the OpenSearch document IDs. `events.jsonl`,
`falco.log` and `compose.log` hold the logs of that run. After the check the
runner stops its own Compose project and keeps the OpenSearch volume. Stop the
dedicated daemon with `sudo bash setup-native-docker.sh --stop`.

## Scope

The check confirms delivery of two real Falco file events to the SIEM. The lab
rules are diagnostic. Risk correlation and incident delivery to Alertflex are
disabled in the Compose file.

## Result of 2026-12-10

**PASS 2/2**, run `20261210-190250-99a33b` finished at 22:03 MSK. Confirmed the
opening of the evidence file for writing (`severity_id=3`) and the opening of
the synthetic fixture for reading (`severity_id=4`). OpenSearch holds both OCSF
findings with `class_uid=2004`, `type_uid=200401` and Consumer ID `42`.
[Run report](../../.local/lab-falco/runs/20261210-190250-99a33b/run.json) ·
[CTest 20/20](../../.local/lab-falco/ctest.log)
