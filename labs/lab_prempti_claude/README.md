# Claude Code, Prempti, Falco and Altprobe

The lab exercises the chain **Claude Code → Prempti → Falco JSONL → Altprobe →
OpenSearch**. For Claude Code a local mock reproduces Anthropic Messages API
requests. The mock offers to read one synthetic file through `Read` and confirms
its contents when the client returns the tool result.

Prempti 0.2.1 registers the standard hook and starts the Falco build bundled with
its distribution. Falco processes the `coding_agent` source in `nodriver` mode and
writes regular JSONL to `falco.log`. Altprobe reads that file through
`SOURCES_FALCO_LOG` and stores an OCSF `2004 Detection Finding` in OpenSearch.
[How Prempti works](https://github.com/falcosecurity/prempti/blob/v0.2.1/CLAUDE.md) ·
[Claude Code gateway configuration](https://code.claude.com/docs/en/llm-gateway)

The Claude container runs with `network_mode: none`. The client, the mock API and
Prempti use the container's loopback interface. No Anthropic account login is
required. The synthetic file of the current run is mounted into the container.
OpenSearch listens on the Linux host loopback on a port chosen by the runner.

## What the analyst can see

- **Tool request.** The `PreToolUse` alert names `Read` and includes the Claude
  session ID, the tool call ID, and the synthetic file path.
- **Tool result.** The local model mock confirms that Claude Code returned the
  file contents. The runtime file-open event is demonstrated in the separate
  [gVisor lab](../lab_falco_gvisor/README.md).
- **SIEM evidence.** The OpenSearch finding contains the Falco alert text, rule
  and structured fields. The runner links that document to the original alert.

```mermaid
flowchart LR
    Claude[Claude Code] -->|PreToolUse| Prempti
    Prempti -->|coding_agent| Falco
    Falco -->|JSONL file| Altprobe
    Altprobe -->|OCSF 2004| OpenSearch
```

This lab reads the Falco file. Deployments can also deliver Falco JSON through
Redis with `SOURCES_FALCO_REDIS`. The lab runs with a local mock model and
OpenSearch as its SIEM.

## Run

Linux x86-64 or Ubuntu WSL and Docker Engine with Compose v2 are required.
The [shared lab image](../common/altprobe/Dockerfile) installs Altprobe from
GitHub Release `v1.0.2`. Prepare the workload artifacts first.
On a machine with access to GitHub and npm run this from the lab directory:

```bash
python3 -B prepare.py
```

On Windows run the same command as `python -B prepare.py`. Archives are verified
against pinned hashes and stored in `altprobe/.local/lab-prempti/downloads/`. The
run needs the `python:3.12-slim` image on Debian 13, `ubuntu:22.04` and
`opensearchproject/opensearch:2.19.1`. Pull them on the same Docker Engine in
advance if necessary.

In Linux or WSL, from the lab directory, run:

```bash
python3 -B run.py
```

The runner uses `unix:///var/run/docker.sock`. Pass `--docker-host` to use another
local Unix socket. Every run gets its own Compose project name and OpenSearch
volume. At the end the containers of that run are stopped and the volume is kept.
Use `--no-build` with a prebuilt `altprobe-lab-prempti-claude:local` image. The runner
still checks the binary and current package digest. When WSL cannot reach
GitHub, pass the digest from the published `SHA256SUMS` through `ALTPROBE_PACKAGE_SHA256`.

## What the check confirms

The runner matches the Claude Code session, the test file path and the `Read`
tool call ID across two sources. First it finds the source Falco JSON with
`agent.name=claude_code` and `tool.name=Read`. Then it finds the OCSF document of
the same finding and compares `unmapped.falco.output_fields` with the source
Falco fields, and `message` plus `finding_info.desc` with the Falco alert text.
The runner verifies the running Altprobe binary against the GitHub release
receipt before and after the check.

The `run.json` report, the Falco log, the Claude output, the mock API
confirmation and a copy of the matched document in
`evidence/opensearch-finding.json` are stored in
`altprobe/.local/lab-prempti/runs/<run-id>/`.
