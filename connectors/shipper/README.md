# Log shipper

Reads line-oriented JSON/JSONL from Suricata, OpenShell, Falco and Docker Sandboxes and pushes
each line into a Redis list consumed by Altprobe (`SOURCES_<NAME>_REDIS`).

Use `connectors/shipper` as the Docker build context and update that path in
existing Compose files when upgrading. The CLI and configuration format stay
the same.

```json
{
  "redis_host": "redis",
  "redis_port": 6379,
  "sources": {
    "suricata": {
      "path": "/var/log/suricata/eve.json",
      "redis_key": "log_suri",
      "consumer_id": "42",
      "consumer_name": "claude-code-dev",
      "host_name": "lab-node",
      "event_types": ["tls", "dns", "flow", "http", "alert"]
    }
  }
}
```

Only configured sources are read. Files are tailed from the current offset;
rotation and truncation are detected by inode/size. `--once` drains the current
files and exits, which is useful in CI.

`consumer_id` is the Alertflex `agents.rec_id` (`id`/`consumerId`), not a hostname
or container name; `consumer_name` is the display `client_name`. `host_name` is an
optional network label. `event_types` is an optional allow-list, for example
Suricata EVE records.

**`consumer_id` is mandatory and must be the Alertflex `agents.rec_id`.** The
same numeric id is sent by the gateway/proxy in HTTP logs and is written to the
OCSF `agent.id` expected by Altprobe. The shipper accepts it from the source
`consumer_id` or from the record (`consumer_id`, `agent.id`, or
`metadata.consumer_id`); if both are present they must match. Missing,
non-numeric, leading-zero, out-of-range (`> Java long`) or conflicting ids are
dropped, and the file offset advances so they are not retried. The shipper does
not guess an agent from hostname or source IP, because that would merge
different workloads into one correlation identity.

A source-level `consumer_id` is valid only when that source is dedicated to one
agent. A Suricata sensor or an OpenShell gateway normally serves several
workloads; assigning one `consumer_id` to the whole source would falsely merge
them. For OpenShell use an identity map:

```json
{
  "identity_map": "consumer-map.json",
  "sources": {
    "openshell": {"path": "/var/log/openshell/ocsf.jsonl", "redis_key": "log_openshell"}
  }
}
```

```json
{
  "sandboxes": {
    "00000000-0000-4000-8000-000000000042": "42",
    "00000000-0000-4000-8000-000000000043": {"consumer_id": "43"}
  }
}
```

The shipper looks up `device.container.uid/name` (supervisor) and
`unmapped.sandbox_id/sandbox_name` (gateway). Prefer sandbox UUIDs because
names can be reused. All matching aliases must resolve
to the same ID. A configured map with no usable entries drops every record.
Records with no matching alias or with conflicting IDs are also dropped. The
same numeric ID must be the authenticated Consumer ID in the corresponding
gateway HTTP observation. See the
[identity provisioning guide](../../labs/IDENTITY-PROVISIONING.md).

Unit checks:

```bash
python3 -m unittest discover -s connectors/shipper -p 'test_*.py'
```

## Delivery behavior

The shipper waits for the terminating newline before parsing a JSONL record.
Partial writes keep the offset at the record's beginning. Invalid JSON,
invalid UTF-8 and non-object JSON values are skipped; a malformed event type
cannot stop the other sources. Each successfully acknowledged Redis push
advances the in-memory offset, so a later failure retries the unacknowledged
suffix rather than replaying the acknowledged prefix.

Offsets are not persisted: restarting the shipper replays existing files.
An ambiguous Redis acknowledgement can also duplicate a record. This is not
an exactly-once or durable end-to-end queue. `--once` processes complete lines
currently available and leaves an unfinished tail for a later invocation.

## Docker Sandboxes audit directory

Run the shipper on the machine that owns the audit files, or mount the
directory read-only in the shipper container. On Windows the default directory
is `%LOCALAPPDATA%\DockerSandboxes\sandboxes\logs\auditkit`. Use the expanded
path in the JSON file. For example, with a read-only mount at `/auditkit`:

```json
{
  "redis_host": "redis",
  "sources": {
    "docker": {
      "directory": "/auditkit",
      "state_file": "/state/docker-audit.done",
      "normalize": "docker_sandboxes",
      "redis_key": "log_docker_sandboxes"
    }
  }
}
```

Mount writable persistent storage at `/state` and configure
`SOURCES_DOCKER_SANDBOXES_REDIS=log_docker_sandboxes` in Altprobe. The shipper
reads finalized files, trims Docker account usernames and email fields, and
advances the checkpoint once Redis acknowledges a file. An interrupted file
may replay after a process restart. The Docker route accepts source audit
records without an Alertflex Consumer ID. The other shipper routes retain
their existing identity checks.

See [OpenShell](../../labs/lab_openshell/README.md) and
[Suricata](../../labs/lab_suricata/README.md).
