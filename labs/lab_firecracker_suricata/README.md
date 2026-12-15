# lab_firecracker_suricata: Firecracker microVM egress → Suricata → Redis → Altprobe

This lab boots one real Firecracker microVM and observes its network traffic with
Suricata. A small static traffic client inside the guest sends DNS, TLS and HTTP
requests to local endpoints. Suricata captures a **per-VM TAP**, the shared shipper
forwards EVE records to Redis, and Altprobe writes:

- `ocsf-1.8.0-4003-dns_activity*` — DNS queries and answers (`query.hostname`);
- `ocsf-1.8.0-4001-network_activity*` — TLS (`tls.sni`) and flows
  (`traffic.bytes`), distinguished by `unmapped.source_event_type`;
- `ocsf-1.8.0-4002-http_activity*` — HTTP requests;
- `ocsf-1.8.0-2004-detection_finding*` — Suricata alerts.

The lab verifies the network path and one IDS signature; it does not contact a real
external AI provider. It is a separate lab from [`lab_suricata`](../lab_suricata/README.md):
that lab remains the portable, Docker-only Suricata path test and has no KVM
requirement.

## Topology and identity

```text
Firecracker microVM (172.29.0.50)
  └─ virtio-net -> per-VM TAP fc-tap0
       └─ lab bridge 172.29.0.1 (172.29.0.0/24)
            ├─ DNS  172.29.0.20  (CoreDNS; A answers -> 172.29.0.30)
            ├─ TLS  172.29.0.30
            └─ HTTP 172.29.0.40
       Suricata captures fc-tap0 (not the shared bridge)
            └─ EVE -> shipper -> Redis log_suri -> Altprobe -> OCSF -> OpenSearch
```

**One microVM = one TAP = one consumer.** This lab has one microVM, one tap
`fc-tap0`, and consumer ID `43` in the shipper and Altprobe (`agent.id=43`,
`src_endpoint.ip=172.29.0.50`, `device.hostname=firecracker-node`). Capturing a
shared bridge without per-VM taps cannot attribute events to this VM. Scaling to
more microVMs requires one TAP, one sensor instance/interface binding and one
consumer identity per VM; a single shared sensor is not enough for attribution.

## Reuse from lab_suricata

- DNS, TLS and HTTP endpoint images/configuration from `lab_suricata`;
- the shared `connectors/shipper` and its Suricata normalizer;
- `ids-rules/suricata.rules`;
- OpenSearch templates and dashboards from `lab_suricata/opensearch`;
- the Suricata OCSF assertions in `lab_suricata/tests/test_suricata.py`.

The lab-specific parts are the Firecracker microVM image/rootfs, the per-VM TAP
creation, and the Firecracker attribution checks.

## Requirements

- Linux **x86_64** with KVM: `/dev/kvm` must be available to the Docker host and
  the Firecracker container. WSL2 needs nested virtualization enabled.
- A **native Docker daemon on the same host** because the lab uses `network_mode:
  host` and host TAP devices. Docker Desktop's host-network namespace is its Linux
  VM, not the Windows/WSL host, so Docker Desktop alone is not sufficient.
- Privileged containers with `/dev/kvm` and `/dev/net/tun`.
- Network access during the image build for the pinned Firecracker v1.18.0
  binary, the pinned 6.1.128 guest kernel, Go and Ubuntu base images. The
  Firecracker binary, kernel and Altprobe release package are verified by SHA-256.

For WSL2 run the lab from the WSL distribution with the native Docker daemon, for
example:

```bash
export DOCKER_HOST=unix:///var/run/docker.sock
python3 labs/run_source_lab.py firecracker_suricata start
```

The `DOCKER_HOST` may be omitted when the WSL `docker` CLI already uses the
native daemon. Verify with `docker info` that host networking and `/dev/kvm` are
available.

## Start

From the repository root:

```bash
python3 labs/run_source_lab.py firecracker_suricata start
```

The runner builds the images from the published Altprobe release, starts the
Compose stack, waits for Suricata to be healthy, and then the Firecracker service
boots the microVM. The Firecracker container is expected to exit successfully
after the guest traffic script finishes and the guest reboots; the runner and test
allow that successful exit. The guest receives the run ID as a kernel boot
argument and uses it for the `run-<run>.api.anthropic.com` DNS marker.

## Test

```bash
python3 labs/run_source_lab.py firecracker_suricata test
```

Expected: `status=PASS checks=6`.

The test waits for the Firecracker container to exit with code 0, then runs the
shared Suricata OCSF checks and the Firecracker-specific attribution checks:

1. OCSF 4001 has TLS SNI `api.anthropic.com` and `example.org`, plus a non-zero
   flow record.
2. OCSF 4003 has the run-specific DNS query and `example.org`.
3. OCSF 4002 has the benign `GET /health` request.
4. OCSF 2004 has alert SID `1000105` (`SIG_HTTP_MCP_TOOLS_CALL`).
5. TLS is not stored as OCSF 4007 SSH Activity.
6. The OCSF events carry consumer `43` and source `172.29.0.50`, proving they came
   from the microVM through the per-VM TAP.

The Suricata rule/config test runs before capture; a sensor that loads zero
custom signatures is not considered healthy.

## Open

- OpenSearch: `http://127.0.0.1:19201`
- Dashboards: `http://127.0.0.1:5602/app/dashboards`
- TLS/SNI: `Network Activity (4001) - TLS/SNI Overview`
- Flows: `Network Activity (4001) - Flows`
- DNS: `DNS Activity (4003) - Query Overview`
- Detection findings: `OCSF Detection Findings`

## Stop

```bash
python3 labs/run_source_lab.py firecracker_suricata stop
```

`stop` and a plain `docker compose down` keep OpenSearch data, Suricata logs and
spool volumes. The Suricata entrypoint removes the per-VM TAP on shutdown. If a
stale tap remains after a forced stop, remove it with:

```bash
sudo ip link del fc-tap0
```

## What is and is not visible

Suricata sees the guest's **network traffic on the per-VM TAP**: DNS, TLS SNI,
HTTP, flows and IDS alerts.

It does **not** see:

- Firecracker MMDS traffic (169.254.169.254, served by the VMM);
- vsock or the Firecracker API socket and its host logs;
- guest process, file, syscall or kernel telemetry. There is no Falco view inside
  the guest and no host-side visibility into guest syscalls;
- encrypted payloads beyond TLS metadata/SNI.

This is network monitoring and detection, not enforcement: the lab produces
Suricata alerts and OCSF observations, it does not block packets. The traffic
client uses only local endpoints and no real provider is contacted.

## Security notes

- This lab is local-only. Published ports bind `127.0.0.1`, OpenSearch runs with
  its security plugin disabled and the credentials are lab placeholders.
- The Suricata and Firecracker containers run `privileged` on the host network
  because they need raw capture, TAP creation and `/dev/kvm`. Run them on a
  disposable Linux/WSL host or lab VM, not on a shared or production machine.
- Do not use the lab's self-signed TLS endpoint as a production endpoint.
- The Firecracker guest rootfs is a minimal BusyBox rootfs with one statically
  linked Go traffic client; no SSH server or interactive login is exposed.
