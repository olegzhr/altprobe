#!/usr/bin/env python3
"""Ship JSONL files to Altprobe.

The shipper is deliberately generic: a JSON config lists files, target Redis
keys and optional event-type filters. It does not run any sensor process.

Identity contract for Suricata, OpenShell and Falco: records carry a numeric Alertflex
`agents.rec_id` as `consumer_id` (also written as OCSF `agent.id`). The id may
come from the source config or from the record; if both are present they must
match. Unattributed host events are retained.
"""
from __future__ import annotations
import argparse
import json
from uuid import UUID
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
    identity_map: dict[str, tuple[str, str]] | None = None
    offset: int = 0
    inode: int | None = None


def load_identity_map(value: str, config_path: Path) -> dict[str, tuple[str, str]] | None:
    """Index the same UUID-bound records consumed by Ctrlprobe."""
    if not value:
        return None
    entries = json.loads((config_path.parent / value).read_text(encoding="utf-8"), object_pairs_hook=unique_fields)["sandboxes"]
    result = {}
    seen, names = set(), set()
    for uid, item in entries.items():
        if not isinstance(item, dict):
            raise ValueError("Expected sandbox binding object")
        cid, name = str(item["consumer_id"]).strip(), item["sandbox_name"]
        if (str(UUID(uid)) != uid or not isinstance(name, str) or not name.strip() or name.startswith("-") or not valid_consumer_id(cid)
                or uid in result or name in names or name in entries or cid in seen):
            raise ValueError("Invalid or ambiguous sandbox mapping")
        result[uid] = (cid, name)
        names.add(name)
        seen.add(cid)
    return result


def load_config(path: Path) -> tuple[dict, list[Source]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    sources = []
    identity_map = load_identity_map(str(document.get("identity_map", "")), path)
    for name, item in document.get("sources", {}).items():
        if "directory" in item:
            raise ValueError(f"{name}: directory inputs are not supported; configure a JSONL path")
        filename = item.get("path")
        if not filename:
            continue
        mode = str(item.get("normalize", ""))
        runtime = item.get("runtime_type", "sandbox" if name.startswith("openshell") else "host")
        if runtime not in ("host", "sandbox"):
            raise ValueError("Unknown runtime type")
        if runtime == "sandbox" and identity_map is None and not valid_consumer_id(item.get("consumer_id", "")):
            raise ValueError("Sandbox needs a UUID mapping or a dedicated source binding")
        sources.append(Source(
            name=name,
            path=Path(filename),
            key=item["redis_key"],
            consumer_id=str(item.get("consumer_id", "")),
            consumer_name=str(item.get("consumer_name", "")),
            host_name=str(item.get("host_name", "")),
            normalize=mode,
            event_types=set(item.get("event_types", [])),
            identity_map=identity_map if runtime == "sandbox" else None,
        ))
    return document, sources


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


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
        container = (document.get("device") or {})
        container = container.get("container") if isinstance(container, dict) else None
        extra = document.get("unmapped")
        uids = [obj.get(field) for obj, field in ((container, "uid"), (extra, "sandbox_id"))
                if isinstance(obj, dict) and obj.get(field)]
        if not uids or any(not isinstance(uid, str) or uid not in source.identity_map for uid in uids):
            return None
        if len(set(uids)) != 1:
            return None
        mapped, expected_name = source.identity_map[uids[0]]
        for obj, field in ((container, "name"), (extra, "sandbox_name")):
            if isinstance(obj, dict) and obj.get(field) not in (None, "", expected_name):
                return None
        if record_id and record_id != mapped:
            return None
        if source.consumer_id and source.consumer_id.strip() != mapped:
            return None
        identity = mapped
    else:
        if source.name.startswith("openshell") and not source.consumer_id:
            return None
        if source.consumer_id and record_id and record_id != source.consumer_id.strip():
            return None
        identity = record_id or source.consumer_id.strip()

    if not identity and source.identity_map is None and not source.name.startswith("openshell"):
        document["identity_source"] = "unknown"
        return document
    document["identity_source"] = ("sandbox_mapping" if source.identity_map is not None
                                   else "shipper_config" if source.consumer_id else "record")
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
                document = json.loads(line, object_pairs_hook=unique_fields)
            except (ValueError, RecursionError):
                source.offset = handle.tell()
                continue
            if not isinstance(document, dict):
                print(f"shipper: {source.name}: skipping non-object JSON", file=sys.stderr)
                source.offset = handle.tell()
                continue
            document = normalize(source, document)
            if document is None:
                print(
                    f"shipper: {source.name}: dropping record without a valid source identity",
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
                "agents.rec_id; unattributed host events will be shipped as unknown",
                file=sys.stderr,
            )
    client = None
    if sources:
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
