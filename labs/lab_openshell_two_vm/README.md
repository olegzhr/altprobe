# Two OpenShell microVMs with native supervisor identity

This lab runs two OpenShell `vm` sandboxes and verifies that the native
supervisor OCSF identifies each sandbox independently. There is no Suricata
instance and no per-sandbox egress proxy.

Both microVMs make a direct HTTP request through the OpenShell supervisor to a
small host target. The supervisor records the real sandbox UUID in
`device.container.uid`; the shipper's `identity_map` maps those UUIDs to
Consumers `44` and `45`. Altprobe reads the native OpenShell OCSF from Redis and
indexes OCSF 4001/4002 in OpenSearch.

## Architecture

```text
OpenShell gateway (shared 0.1.9 VM gateway)
  ├─ microVM A (UUID 1) ─┐
  │                      ├─ OpenShell supervisor ── direct HTTP ── host target
  └─ microVM B (UUID 2) ─┘      │
                          native OCSF 4001/4002 with device.container.uid
                                │
                                ├─ collect.sh -> supervisor OCSF spool
                                ├─ shipper identity_map UUID -> Consumer 44/45
                                └─ Redis log_openshell -> Altprobe -> OpenSearch
```

The host target is a plain HTTP server owned by the runner; it is the endpoint
of the test request, not an egress proxy. The target sees the supervisor's host
connection. The sandbox identity comes exclusively from the OpenShell
supervisor's native OCSF.

Each sandbox gets a narrow policy allowing only the host target endpoint
(`read-only:rest`) and then makes two requests:

- an allowed `GET` to `http://host.docker.internal:<target-port>/vm-a` or
  `/vm-b`;
- a denied request to `https://blocked.example/`.

The allowed request produces native 4001 allowed and 4002 HTTP records. The
denied request produces a native 4001 denied record. The shipper maps both
sandboxes by `device.container.uid`; no network address is invented for a
microVM.

## Requirements

- Linux x86-64 or WSL 2 with read/write `/dev/kvm`.
- Docker Engine and Docker Compose v2 on the same Linux host.
- OpenShell CLI 0.1.9 and the shared host VM gateway. `run.py` starts it through
  the sibling `lab_openshell/openshell/run_gateway.sh` when it is not ready.
- The supervisor must be able to reach the host target via
  `host.docker.internal`. In the observed 0.1.9 supervisor its policy DNS maps
  the name to the host loopback; the policy endpoint uses the host name, the
  assigned host port and `allowed-ip`.
- The local `python:3.12-slim`, `redis:7-alpine` and
  `opensearchproject/opensearch:2.19.1` images, plus the lab Altprobe/shipper
  images for `--no-build` runs.
- One run at a time. The two sandboxes are created from the base Python image;
  the support stack uses its own Compose project and OpenSearch volume.

## Run

From this directory on Linux or WSL:

```bash
python3 -B run.py
```

The runner:

1. Starts Redis and OpenSearch.
2. Starts a host HTTP target, creates two `python:3.12-slim` microVMs, applies
   each sandbox's one-endpoint policy, and runs the allowed and denied requests.
3. Collects the supervisor OCSF for both UUIDs, writes the shipper identity map
   (`UUID A -> 44`, `UUID B -> 45`), starts the shipper and Altprobe.
4. Verifies both guest kernels, both sandbox UUIDs, native supervisor
   4001 allowed/denied and 4002 events, the target requests, and OCSF documents
   for Consumers 44/45.
5. Deletes or keeps the sandboxes according to `--keep-sandboxes`, stops the
   target, and removes the Compose containers. The OpenSearch volume and run
   evidence remain.

Useful options:

```bash
python3 -B run.py --no-build        # use existing support images
python3 -B run.py --keep-sandboxes  # keep both microVMs for inspection
```

## Result

The verified run is `20261217-070715-8fd8af` (PASS):

- sandbox A: `vma-6d05db`, UUID
  `665813b1-2ce0-4fda-a466-a28a23ec4eb9`, Consumer `44`;
- sandbox B: `vmb-43ad11`, UUID
  `43f88724-bd93-46ca-b27e-fef842d826e4`, Consumer `45`;
- both guests ran kernel `6.12.109`; host kernel
  `6.18.58.1-microsoft-standard-WSL2`;
- the host target received `/vm-a` and `/vm-b` directly through the
  OpenShell supervisor;
- the supervisor produced native allowed/denied 4001 and 4002 HTTP records
  for both UUIDs;
- `shipper-identity.json` maps both UUIDs to Consumers `44`/`45`;
- OpenSearch contains OCSF 4001 allowed/denied and 4002 HTTP documents for
  both Consumers; no Suricata or egress-proxy component is involved.

[run.json](../../.local/openshell-two-vm/runs/20261217-070715-8fd8af/run.json) ·
[identity-map.json](../../.local/openshell-two-vm/runs/20261217-070715-8fd8af/identity-map.json) ·
[compose log](../../.local/openshell-two-vm/runs/20261217-070715-8fd8af/compose.log)

The report contains the two sandbox UUIDs, guest kernels, target requests,
supervisor OCSF excerpts, identity map, Altprobe release and OCSF documents.

## Boundaries

- This lab has no per-VM NIC and does not claim one. The native supervisor
  sees the sandbox UUID; the target sees only the supervisor's host connection.
- It deliberately has no packet sensor. If an independent packet sensor is
  required, it must live at a separate egress boundary with an identity chosen
  outside OpenShell; that is a different architecture.
- The mapping is a static two-sandbox identity map. It is a lab fixture, not a
  dynamic registry.
- The two sandboxes use the same target endpoint and policy shape; the lab
  verifies identity separation, not different destinations.
- This lab shares the host gateway with `lab_openshell`; it does not start a
  second gateway.
