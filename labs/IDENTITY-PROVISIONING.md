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
    "00000000-0000-4000-8000-000000000042": {"consumer_id":"42", "sandbox_name":"agent-42"},
    "00000000-0000-4000-8000-000000000043": {"consumer_id":"43", "sandbox_name":"agent-43"}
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

## OpenShell microVM identity

The OpenShell VM compute driver gives a sandbox its own guest kernel but no
network interface of its own. The host supervisor carries egress for its
sandbox. A host-level Suricata sensor therefore cannot identify an OpenShell
microVM by a per-VM TAP or source IP. The supervisor's own OCSF events carry
`device.container.uid` for the sandbox UUID; per-sandbox attribution should use
that native field, not an invented network address.

The [two-VM lab](lab_openshell_two_vm/README.md) demonstrates native
two-sandbox attribution: two microVMs make direct HTTP requests through the
supervisor, the supervisor writes native 4001/4002 records with each sandbox
UUID, and the shipper `identity_map` maps those UUIDs to Consumers 44/45. It has
no Suricata and no egress proxy and does not add a guest NIC.

## Lab scope

The [OpenShell lab](lab_openshell/README.md),
experimental [OpenShell Claude lab](lab_openshell_claude/README.md),
[two-VM lab](lab_openshell_two_vm/README.md) and
[Suricata lab](lab_suricata/README.md) use fixture Consumer IDs `42`, `44` and
`45` for dedicated sources; the two-VM lab consumes the native supervisor
records through the identity map, while the Suricata lab consumes EVE JSON. They check telemetry ingestion and normalization.
To validate Alertflex-backed identity, use issued credentials, provision new
sandbox mappings, and confirm that the authenticated proxy and sandbox
observations agree on the Consumer ID for each workload.

See the [shipper configuration](../connectors/log-shipper/README.md)
for supported fields and delivery behavior.
