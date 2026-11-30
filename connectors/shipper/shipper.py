#!/usr/bin/env python3
"""Ship Suricata/OpenShell JSONL files to Altprobe Redis lists.

The shipper is deliberately generic: a JSON config lists files, target Redis
keys and optional event-type filters. It does not run any sensor process.

Identity contract: every shipped record must carry a numeric Alertflex
`agents.rec_id` as `consumer_id` (also written as OCSF `agent.id`). The id may
come from the source config or from the record; if both are present they must
match. Missing, malformed, non-numeric or conflicting ids are dropped, matching
Alertflex GatewayAgentObservation.
"""
from __future__ import annotations
import argparse
import json
import os
import signal
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import redis


@dataclass
class Source:
    name: str
    path: Path
    key: str
    consumer_id: str = ""
    consumer_name: str = ""
    host_name: str = ""
    normalize: str = ""
    event_types: set[str] = field(default_factory=set)
    identity_map: dict[str, str] | None = None
    offset: int = 0
    inode: int | None = None


def load_identity_map(value: str, config_path: Path) -> dict[str, str] | None:
    """Load sandbox/container -> consumer_id mappings.

    Accepted shape:
      {"sandboxes": {"agent-a": "42", "uid-...": {"consumer_id": "43"}}}
    The file must not contain API keys or other secrets.
    """
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute():
        path = config_path.parent / path
    raw = json.loads(path.read_text(encoding="utf-8"))
    sandboxes = raw.get("sandboxes", raw) if isinstance(raw, dict) else raw
    if not isinstance(sandboxes, dict):
        raise ValueError(f"identity_map must contain an object of sandbox mappings: {path}")
    result: dict[str, str] = {}
    for key, entry in sandboxes.items():
        if not isinstance(key, str) or not key:
            continue
        if isinstance(entry, str):
            consumer = entry
        elif isinstance(entry, dict):
            consumer = entry.get("consumer_id", "")
        else:
            continue
        consumer = str(consumer).strip()
        if valid_consumer_id(consumer):
            result[key] = consumer
    return result


def load_config(path: Path) -> tuple[dict, list[Source]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    sources = []
    identity_map = load_identity_map(str(document.get("identity_map", "")), path)
    for name, item in document.get("sources", {}).items():
        if not item.get("path"):
            continue
        sources.append(Source(
            name=name,
            path=Path(item["path"]),
            key=item["redis_key"],
            consumer_id=str(item.get("consumer_id", "")),
            consumer_name=str(item.get("consumer_name", "")),
            host_name=str(item.get("host_name", "")),
            normalize=str(item.get("normalize", "")),
            event_types=set(item.get("event_types", [])),
            identity_map=identity_map,
        ))
    return document, sources


def valid_consumer_id(value: str) -> bool:
    """Match Alertflex GatewayAgentObservation.consumerReference.

    Positive decimal rec_id, at most 19 digits, no leading zero. The proxy
    sends the same value, so a free-form sensor name is not an identity.
    """
    value = str(value).strip()
    if not value or not value.isascii() or not value.isdigit() \
            or value.startswith("0") or len(value) > 19:
        return False
    return int(value) <= 9223372036854775807  # Java long / Alertflex rec_id


def record_consumer_ids(document: dict) -> list[str]:
    values: list[str] = []
    agent = document.get("agent")
    if isinstance(agent, dict) and agent.get("id") not in (None, ""):
        values.append(str(agent["id"]).strip())
    if document.get("consumer_id") not in (None, ""):
        values.append(str(document["consumer_id"]).strip())
    metadata = document.get("metadata")
    if isinstance(metadata, dict) and metadata.get("consumer_id") not in (None, ""):
        values.append(str(metadata["consumer_id"]).strip())
    return values


def sandbox_keys(document: dict) -> list[str]:
    keys: list[str] = []
    device = document.get("device")
    container = device.get("container") if isinstance(device, dict) else None
    if isinstance(container, dict):
        for name in ("uid", "name"):
            value = container.get(name)
            if isinstance(value, str) and value.strip():
                keys.append(value.strip())
    unmapped = document.get("unmapped")
    if isinstance(unmapped, dict):
        for name in ("sandbox_id", "sandbox_name"):
            value = unmapped.get(name)
            if isinstance(value, str) and value.strip():
                keys.append(value.strip())
    return keys


def normalize(source: Source, document: dict) -> dict | None:
    if source.host_name:
        document["hostname"] = source.host_name
        document["host_name"] = source.host_name

    ids = record_consumer_ids(document)
    if ids:
        if any(not valid_consumer_id(value) for value in ids) or len(set(ids)) != 1:
            return None
        record_id = ids[0]
    else:
        record_id = ""

    # A configured map remains authoritative even if it has no usable entries.
    if source.identity_map is not None:
        mapped_ids = {source.identity_map[key] for key in sandbox_keys(document)
                      if key in source.identity_map}
        if len(mapped_ids) != 1:
            return None
        mapped = mapped_ids.pop()
        if record_id and record_id != mapped:
            return None
        if source.consumer_id and source.consumer_id.strip() != mapped:
            return None
        identity = mapped
    else:
        if source.consumer_id and record_id and record_id != source.consumer_id.strip():
            return None
        identity = record_id or source.consumer_id.strip()

    if not valid_consumer_id(identity):
        return None

    agent = document.get("agent")
    if not isinstance(agent, dict):
        agent = {}
    agent["id"] = identity
    if source.consumer_name:
        agent["name"] = source.consumer_name
    document["agent"] = agent
    return document


def send(client: redis.Redis, source: Source, line: bytes) -> None:
    line = line.strip()
    if line:
        client.rpush(source.key, line)


def tail_once(client: redis.Redis, source: Source) -> bool:
    try:
        handle = source.path.open("rb")
    except FileNotFoundError:
        return False
    with handle:
        # The collector can replace the spool while the shipper is opening it.
        stat = os.fstat(handle.fileno())
        if source.inode != stat.st_ino or stat.st_size < source.offset:
            source.offset, source.inode = 0, stat.st_ino
        if stat.st_size == source.offset:
            return False
        initial_offset = source.offset
        handle.seek(source.offset)
        while True:
            line = handle.readline()
            if not line or not line.endswith(b"\n"):
                # The writer may still be appending this record. Retry from its
                # beginning; never commit the position inside a JSONL record.
                break
            try:
                document = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                source.offset = handle.tell()
                continue
            if not isinstance(document, dict):
                print(f"shipper: {source.name}: skipping non-object JSON", file=sys.stderr)
                source.offset = handle.tell()
                continue
            document = normalize(source, document)
            if document is None:
                print(
                    f"shipper: {source.name}: dropping record without a valid consumer_id",
                    file=sys.stderr,
                )
                source.offset = handle.tell()
                continue
            event_type = document.get("event_type")
            if source.event_types and (not isinstance(event_type, str) or event_type not in source.event_types):
                source.offset = handle.tell()
                continue
            send(client, source, json.dumps(document, separators=(",", ":")).encode())
            # Commit each acknowledged record separately. A later Redis error
            # must not replay the already acknowledged prefix of the file.
            source.offset = handle.tell()
    return source.offset != initial_offset


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default=os.getenv("SHIPPER_CONFIG", "/etc/shipper/config.json"))
    parser.add_argument("--once", action="store_true", help="drain current files and exit")
    args = parser.parse_args()
    document, sources = load_config(Path(args.config))
    if not sources:
        print("shipper: no sources configured", file=sys.stderr)
        return 2
    for source in sources:
        if source.identity_map is not None:
            print(
                f"shipper: {source.name}: identity_map loaded ({len(source.identity_map)} entries)",
                file=sys.stderr,
            )
        elif not valid_consumer_id(source.consumer_id):
            print(
                f"shipper: {source.name}: consumer_id is missing or not an Alertflex "
                "agents.rec_id; only records carrying a valid consumer_id will be shipped",
                file=sys.stderr,
            )
    client = redis.Redis(
        host=document.get("redis_host", os.getenv("REDIS_HOST", "redis")),
        port=int(document.get("redis_port", os.getenv("REDIS_PORT", "6379"))),
        decode_responses=False,
        socket_timeout=3,
        socket_connect_timeout=3,
    )
    client.ping()
    running = True

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while running:
        changed = False
        for source in sources:
            try:
                changed |= tail_once(client, source)
            except redis.RedisError as error:
                print(f"shipper: redis unavailable: {error}", file=sys.stderr)
                time.sleep(2)
                break
        if args.once:
            break
        if not changed:
            time.sleep(0.2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
