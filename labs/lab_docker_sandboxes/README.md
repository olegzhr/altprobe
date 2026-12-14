# Altprobe lab - Docker Sandboxes audit

Feeds Docker AI Governance audit records into Altprobe from GitHub Release
`v1.0.2` and verifies the OCSF documents in OpenSearch.

By default the lab uses a **real** local Docker Sandboxes sandbox: it signs in
the `sbx` CLI, creates a sandbox, adds scoped allow/deny network rules, generates
traffic, waits for the daemon to finalize its audit JSONL file and collects that
file. No record is synthesized in this mode. `--fixtures` is an offline fallback
for CI that stages schema-faithful records without a Docker account.

Docker Sandboxes writes one JSON Lines record per policy decision and session
lifecycle event to `audit-<timestamp>-<process-uuid>-<seq>.jsonl` on the host
([audit logs](https://docs.docker.com/ai/governance/organization/audit/),
[record reference](https://docs.docker.com/ai/governance/reference/audit-records/)).

## Credentials

`sbx` needs a Docker sign-in. Non-interactive login reads a Docker Hub personal
access token (read access normally suffices to pull sandbox images; if the login
is rejected, create a token with broader scope):

```bash
cp labs/lab_docker_sandboxes/sbx-auth.env.example labs/lab_docker_sandboxes/.local/sbx-auth.env
# edit .local/sbx-auth.env: SBX_DOCKER_USERNAME, SBX_DOCKER_PAT
```

`.local/` is ignored by git; the token is passed to `sbx login --password-stdin`
and never appears on the command line or in `run.json`. An already signed-in
`sbx` session is reused as is; `SBX_DOCKER_USERNAME` and `SBX_DOCKER_PAT`
environment variables work too. If a session exists, no credentials are needed.

**Licensing:** structured audit files are written for governed users with local
audit delivery enabled (Docker AI Governance subscription, organization policy
enforced). Without it the run stops with `BLOCKED` and keeps
`policy-log.json` as evidence, because `sbx policy log --json` still reports the
decisions but only as aggregates. The lab does not fake a pass in that case.

## Run

The live run requires Docker Compose v2, Python 3.10+, the `sbx` CLI and local
audit delivery. The [shared lab image](../common/altprobe/Dockerfile) downloads
and verifies the GitHub release package. If the published package lacks the
Docker Sandboxes collector, the run reports `BLOCKED` before signing in to `sbx`
or creating a sandbox. The same release requirement applies to fixture mode.

```bash
cd labs/lab_docker_sandboxes
python3 -B run.py
```

The runner:

1. signs `sbx` in from `.local/sbx-auth.env` when the session is missing;
2. creates a sandbox named after the run, adds a sandbox-scoped `deny` for
   `<run-id>.invalid` and an `allow` for `example.com`;
3. runs `curl` inside the sandbox against both hosts, so the proxy records a
   blocked and an allowed request;
4. removes the sandbox and waits for the daemon to finalize `audit-*.jsonl`
   (it renames `.tmp` on rotation or a clean daemon shutdown, so the runner may
   restart `sandboxd` once and records that in `run.json`);
5. copies the finalized files into the run directory, mounts the host audit
   directory read-only into the collector and verifies the OCSF documents of the
   collected `audit_event_id` values.

The report is written to `altprobe/.local/lab-docker-sandboxes/runs/<run-id>/`
together with `audit/`, `policy-log.json`, the collector log and the release
receipt. Each run gets its own Compose project. The default cleanup preserves
volumes. `--keep` leaves the containers running.

Useful flags: `--audit-dir` (default `%LOCALAPPDATA%\DockerSandboxes\sandboxes\logs\auditkit`
on Windows, `~/Library/Logs/com.docker.sandboxes/sandboxes/auditkit/` on macOS,
`${XDG_STATE_HOME:-~/.local/state}/sandboxes/sandboxes/auditkit/` on Linux),
`--audit-wait`, `--sbx`, `--auth-file`.

## Offline mode

```bash
python3 -B run.py --fixtures
```

Stages `fixtures/stage-a.jsonl` and `fixtures/stage-b.jsonl` through the
`audit-01.jsonl`/`audit-02.jsonl` file contract, including a `.tmp` phase, and
checks the fixed classes 4001, 4002, 6002, 6003, 5019, 2004, 0, 0 plus the
checkpoint and restart behaviour. This mode is for CI; it proves the collector,
not Docker's licensing path.

## What is verified

- A finalized audit file is imported from the host directory; a `.tmp` file is
  not read before the daemon renames it.
- Network egress and HTTP evaluations become 4001/4002; an audit-mode deny keeps
  `status_id=0` and no `policy_blocked` flag, an enforced deny is `status_id=2`.
  A live local sandbox only produces `network_egress` records, so real runs
  verify 4001 and use the fixtures for 4002.
- Session, tool invocation, policy sync and data detection become 6002, 6003,
  5019 and 2004. Filesystem mount and C-score records fall back to class 0.
- Docker account identifiers and the HTTP query string never reach OCSF.
- The checkpoint lists exactly the completed files, and a collector restart does
  not replay them (offline mode asserts this directly).
- The binary hash inside the container matches the release receipt.

## Historical checkout results from 2026-12-13

**Real mode PASS**, runs `ds-20261213-real9`, `real11`…`real14`. A live `shell`
sandbox was created, `https://<run-id>.invalid` returned **403** through the
proxy while `https://example.com` returned **200**, and the daemon finalized a
real `audit-*.jsonl`. In `ds-20261213-real14`, built with the P0 mapping, six records produced six
OCSF documents: 4001 for network egress and evaluations, 6002 for the daemon
session. The run also proves the sandbox is removed afterwards and that the
collector hash matches the host build.

What the live data showed and the fixtures could not:

- Local policy decisions carry `enforcement_mode: "off"` (no organization
  governance) even when the proxy actually blocked the request with 403. Those
  records identify the policy source as `local`.
- Docker writes `username` and `user_email` into its records. Altprobe does not
  forward them into OCSF (the verifier asserts their absence), but the copied
  audit files under `.local/.../audit/` contain them: they stay on the machine,
  under git-ignored paths.
- **No HTTP-level records locally.** Requests to `http://` and `https://` hosts
  under local network rules produce only `network_egress` and
  `network_egress_execution`, never `http_request`, so OCSF 4002 is not emitted
  for this setup. `sbx` 0.56.0 exposes only `sbx policy allow|deny network`;
  HTTP rules (method/path constraints) belong to organization policies and the
  cloud API. The 4002 mapping is therefore exercised by the offline fixtures
  until such a policy is available.

Offline mode: runs `ds-20261213-lab1`, `2`, `fix1` and `p1b` **PASS** with eight
documents and the fixed class set (4001, 4002, 6002, 6003, 5019, 2004, 0, 0).
`p1b` adds the Suricata correlation over `fixtures/suricata-eve.jsonl`
(4 records, DNS and SNI for the allowed host, two flows, no denied host).
[run.json (real)](../../.local/lab-docker-sandboxes/runs/ds-20261213-real14/run.json) ·
[run.json (offline)](../../.local/lab-docker-sandboxes/runs/ds-20261213-lab1/run.json)

## Policy decisions and the risk engine (P0)

An enforced deny gets `status_id=2`, `policy_blocked=true` and severity 3.
Docker can report `enforcement_mode=off` for an enforced local or system policy.
An `audit`-mode denial keeps `status_id=0` and informational severity. An allow
gets `status_id=1`, data detections carry severity 3 and entity counts, and
approval decisions carry severity 2. Records retain denial and approval reasons.

Enforced denials and data detections join the risk engine when a Consumer is
configured or both the host and sandbox ID are present. An enforced denial
scores Medium. A denial plus tool or data activity in the same window can reach
High or above and generate an Alertflex incident. The product tests cover this
logic. The lab checks the OCSF records written to OpenSearch.

## Suricata correlation (P1)

Capture `eve.jsonl` on the host proxy egress or downstream at a gateway TAP.
Start the capture before launching the lab and keep it running until Suricata
writes the allowed connection's `flow` record. The verifier scopes evidence to
the egress source IP and the HTTPS attempts' timestamps. It checks normalized
DNS and TLS SNI names for the denied host and joins the allowed SNI to an
outgoing flow with the same EVE `flow_id`.

```bash
python3 -B run.py --suricata-eve /path/to/eve.jsonl --suricata-source-ip 192.0.2.10
```

Use the source IP that Suricata sees for the host proxy. On Docker Desktop the
sandbox traffic leaves through the Windows-side proxy. Fixture mode uses the
bundled EVE evidence and fixed request timestamps. A real run without an EVE
file reports `suricata: not-provided`.

## Known limits of the current collector

- Local sandboxes emit no `http_request` records in `sbx` 0.56.0, so OCSF 4002
  can only be produced from organization or cloud HTTP policies; the fixtures
  keep that mapping covered.
- `filesystem_mount` and `c_score_report` fall back to OCSF class 0 (Base Event).
- Session lifecycle records carry no `sandbox_id` and Docker reuses one audit
  session for several sandboxes, so the runner counts them but attributes only
  records that name the run's sandbox.
- Cloud sandboxes are out of scope: Docker covers their network decisions with
  separate cloud policy logs, not the local audit directory.
