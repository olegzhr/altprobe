# Alertflex identity provisioning for OpenShell and Suricata

Alertflex assigns each Consumer a positive numeric `agents.rec_id`. When
Alertflex-backed authentication is enabled, the proxy validates the key and
logs the Consumer ID resolved from inventory. The API key contains a key ID
and a secret. Keep the key in the workload's secret store and out of telemetry.
Key rotation changes the credential and leaves the Consumer ID stable.

OpenShell and Suricata observations receive their expected Consumer ID from
provisioning. A matching `agent.id` attributes both observations to the same
Consumer. Identifying an individual HTTP attempt still requires request-level
evidence from both sources.

## OpenShell

Use a separate Consumer per sandbox. A gateway can host many sandboxes.

1. Create or locate the Consumer in Alertflex and issue a key for the workload.
2. Create the sandbox, give the workload access to the key, and record the
   sandbox UUID from OpenShell alongside the Consumer ID from inventory.
3. Configure the shipper with a shared identity map or one source per sandbox.
4. Send a workload request through the authenticated proxy and verify that the
   proxy observation and the sandbox observation have the expected Consumer ID.

Set `"identity_map": "consumer-map.json"` in the shipper configuration. Map
stable sandbox UUIDs to Consumer IDs:

```json
{
  "sandboxes": {
    "00000000-0000-4000-8000-000000000042": "42",
    "00000000-0000-4000-8000-000000000043": "43"
  }
}
```

The shipper checks `device.container.uid/name` and
`unmapped.sandbox_id/sandbox_name`. Every matching alias must resolve to the
same ID. With an identity map enabled, records whose sandbox is unknown or
whose identity conflicts with another supplied ID are dropped. If a source
collects one sandbox only, configure that source's `consumer_id` directly.
For several agents in one sandbox, provision an identity at process or session
level before attributing observations to individual agents.

## Suricata

For one agent per Kubernetes pod, Suricata can use a sidecar in the pod's
network namespace and write EVE JSON to a volume shared with the shipper.
Set the shipper source's `consumer_id` in its JSON configuration from the
provisioned pod identity. For example, deployment tooling can render the
configuration from an `alertflex.io/consumer-id` annotation.

A shared node-level sensor observes traffic from multiple workloads. It
needs trusted workload metadata to attribute each event to a Consumer.
Keep process or session identity separate in a multi-agent pod. A pod's IP
address can change and is not a Consumer ID.

## Firecracker

For Firecracker network observations, use one TAP device and one Suricata/shipper
consumer identity per microVM. Capturing a shared host bridge in one sensor mixes
traffic from different VMs and loses attribution. The
[Firecracker lab](lab_firecracker_suricata/README.md) uses one microVM, one
`fc-tap0` and fixture Consumer ID `43`. Scaling to multiple microVMs means
creating a TAP and configuring the corresponding sensor/consumer for each VM,
not adding VMs to the same capture point.

## Lab scope

The [OpenShell lab](lab_openshell/README.md) and
[Suricata lab](lab_suricata/README.md) use fixture Consumer ID `42` for one
dedicated source each. The [Firecracker lab](lab_firecracker_suricata/README.md)
uses fixture Consumer ID `43` on its per-VM TAP. They check telemetry ingestion
and normalization. To validate Alertflex-backed identity, use issued credentials,
provision new sandbox mappings, and confirm that the authenticated proxy and
sandbox observations agree on the Consumer ID for each workload.

See the [shipper configuration](../connectors/shipper/README.md)
for supported fields and delivery behavior.
