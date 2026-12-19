#!/usr/bin/env python3
"""Unit checks for log shipper normalization and delivery."""
import importlib.util
import json
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from pathlib import Path

MODULE = Path(__file__).with_name("shipper.py")
spec = importlib.util.spec_from_file_location("shipper", MODULE)
shipper = importlib.util.module_from_spec(spec)
sys.modules["shipper"] = shipper
spec.loader.exec_module(shipper)


class ShipperTest(unittest.TestCase):
    def test_partial_record_and_rotation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            source = shipper.Source("test", path, "events", consumer_id="42")
            client = Mock()
            path.write_bytes(b'{"a":')
            shipper.tail_once(client, source)
            self.assertEqual(source.offset, 0)
            client.rpush.assert_not_called()
            with path.open("ab") as handle:
                handle.write(b'1}\n{"a":2}\n{"a":')
            shipper.tail_once(client, source)
            self.assertEqual(client.rpush.call_count, 2)
            with path.open("ab") as handle:
                handle.write(b'3}\n')
            shipper.tail_once(client, source)
            self.assertEqual(client.rpush.call_count, 3)
            path.rename(path.with_suffix(".old"))
            path.write_bytes(b'{"new":1}\n')
            shipper.tail_once(client, source)
            self.assertEqual(client.rpush.call_count, 4)

    def test_bad_records_do_not_stop_next_event(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_bytes(b'[]\nnull\n"text"\n42\n{bad}\n\xff\n'
                             b'{"output_fields":{"evt.type":[]}}\n'
                             b'{"event_type":[]}\n{"event_type":"tls"}\n')
            source = shipper.Source("test", path, "events", consumer_id="42",
                                    host_name="node", event_types={"tls"})
            client = Mock()
            shipper.tail_once(client, source)
            client.rpush.assert_called_once()
            self.assertEqual(json.loads(client.rpush.call_args.args[1])["event_type"], "tls")

    def test_spool_replacement_at_open_does_not_replay_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            source = shipper.Source("test", path, "events", consumer_id="42")
            client = Mock()
            path.write_bytes(b'{"seq":1}\n')
            shipper.tail_once(client, source)
            path.write_bytes(b'{"seq":1}\n{"seq":2}\n')
            replacement = path.with_suffix(".tmp")
            replacement.write_bytes(b'{"seq":3}\n{"seq":4}\n')
            real_open = Path.open

            def replace_and_open(path, mode):
                replacement.replace(path)
                return real_open(path, mode)

            with patch.object(Path, "open", replace_and_open):
                shipper.tail_once(client, source)
            shipper.tail_once(client, source)
            self.assertEqual([json.loads(call.args[1])["seq"]
                              for call in client.rpush.call_args_list], [1, 3, 4])

    def test_redis_retry_starts_at_unacknowledged_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_bytes(b'{"a":1}\n{"a":2}\n')
            source = shipper.Source("test", path, "events", consumer_id="42")
            client = Mock()
            client.rpush.side_effect = [1, shipper.redis.ConnectionError("offline")]
            with self.assertRaises(shipper.redis.ConnectionError):
                shipper.tail_once(client, source)
            self.assertEqual(source.offset, len(b'{"a":1}\n'))
            client.rpush.side_effect = None
            shipper.tail_once(client, source)
            record = json.loads(client.rpush.call_args.args[1])
            self.assertEqual(record["a"], 2)
            self.assertEqual(record["agent"]["id"], "42")

    def test_consumer_id_is_stamped_as_agent_id(self):
        source = shipper.Source("test", Path("/none"), "events", consumer_id="42", consumer_name="claude-code")
        document = shipper.normalize(source, {"event_type": "tls"})
        self.assertEqual(document["agent"], {"id": "42", "name": "claude-code"})

    def test_invalid_ids_are_dropped_missing_host_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_bytes(b'{"event_type":"tls"}\n'
                             b'{"event_type":"tls","agent":{"id":"agent-7"}}\n'
                             b'{"event_type":"tls","consumer_id":"042"}\n'
                             b'{"event_type":"tls","consumer_id":"7"}\n')
            source = shipper.Source("test", path, "events")
            client = Mock()
            shipper.tail_once(client, source)
            self.assertEqual(client.rpush.call_count, 2)
            self.assertEqual(json.loads(client.rpush.call_args_list[0].args[1])["identity_source"], "unknown")
            record = json.loads(client.rpush.call_args.args[1])
            self.assertEqual(record["consumer_id"], "7")
            self.assertEqual(record["agent"]["id"], "7")
            self.assertEqual(source.offset, len(path.read_bytes()))

    def test_conflicting_consumer_ids_are_dropped(self):
        source = shipper.Source("test", Path("/none"), "events", consumer_id="42")
        self.assertIsNone(shipper.normalize(
            source, {"event_type": "tls", "agent": {"id": "43"}}))
        self.assertIsNone(shipper.normalize(
            source, {"event_type": "tls", "consumer_id": "42", "agent": {"id": "43"}}))
        document = shipper.normalize(
            source, {"event_type": "tls", "consumer_id": "42"})
        self.assertEqual(document["agent"]["id"], "42")

    def test_identity_map_resolves_per_sandbox(self):
        source = shipper.Source("test", Path("/none"), "events",
                                identity_map={"agent-a": ("42","ai-a"), "sandbox-b": ("43","ai-b")})
        a = shipper.normalize(source, {"event_type": "network",
                                       "device": {"container": {"uid": "agent-a", "name": "ai-a"}}})
        self.assertEqual(a["agent"]["id"], "42")
        b = shipper.normalize(source, {"event_type": "network",
                                       "device": {"container": {"uid": "sandbox-b"}}})
        self.assertEqual(b["agent"]["id"], "43")
        self.assertIsNone(shipper.normalize(source, {
            "event_type": "network", "device": {"container": {"uid": "agent-c"}}}))
        self.assertIsNone(shipper.normalize(source, {
            "event_type": "authentication", "unmapped": {}}))
        self.assertIsNone(shipper.normalize(source, {
            "event_type": "network", "device": {"container": {"uid": "agent-a"}},
            "consumer_id": "43"}))
        gateway = shipper.normalize(source, {
            "event_type": "authentication", "unmapped": {"sandbox_id": "sandbox-b"}})
        self.assertEqual(gateway["agent"]["id"], "43")

    def test_identity_map_loads_relative_to_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapping = root / "consumer-map.json"
            mapping.write_text(json.dumps({"sandboxes": {
                "00000000-0000-4000-8000-000000000001": {"consumer_id":"42", "sandbox_name":"agent-a"}, "00000000-0000-4000-8000-000000000002": {"consumer_id": "43", "sandbox_name":"agent-b"}}}), encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({
                "identity_map": "consumer-map.json",
                "sources": {"openshell": {"path": "/tmp/ocsf.jsonl",
                                          "redis_key": "log_openshell"}}}), encoding="utf-8")
            _, sources = shipper.load_config(config)
            self.assertEqual(sources[0].identity_map, {"00000000-0000-4000-8000-000000000001": ("42","agent-a"), "00000000-0000-4000-8000-000000000002": ("43","agent-b")})

    def test_all_mapped_aliases_must_agree(self):
        source = shipper.Source("test", Path("/none"), "events", identity_map={
            "uuid-a": ("42","agent-a"), "uuid-b": ("43","agent-b")})
        for alias in ({"device":{"container":{"uid":"agent-a"}}},
                      {"device":{"container":{"uid":"uuid-a","name":"wrong"}}},
                      {"device": {"container": {"uid": "uuid-a", "name": "agent-b"}}},
                      {"device": {"container": {"uid": "uuid-a"}},
                       "unmapped": {"sandbox_id": "uuid-b"}}):
            with self.subTest(alias=alias):
                self.assertIsNone(shipper.normalize(source, {**alias, "consumer_id": "42"}))
        event = shipper.normalize(source, {
            "device": {"container": {"uid": "uuid-a", "name": "agent-a"}},
            "unmapped": {"sandbox_id": "uuid-a", "sandbox_name": "agent-a"},
        })
        self.assertEqual(event["agent"]["id"], "42")

    def test_empty_configured_map_cannot_fall_back_to_consumer_id(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            config.write_text(json.dumps({
                "identity_map": "consumer-map.json",
                "sources": {"openshell": {"path": "/tmp/ocsf.jsonl",
                                          "redis_key": "log_openshell", "consumer_id": "42"}},
            }), encoding="utf-8")
            for sandboxes in ({},):
                with self.subTest(sandboxes=sandboxes):
                    (root / "consumer-map.json").write_text(
                        json.dumps({"sandboxes": sandboxes}), encoding="utf-8")
                    _, sources = shipper.load_config(config)
                    self.assertIsNone(shipper.normalize(sources[0], {
                        "agent": {"id": "42"}, "unmapped": {"sandbox_name": "agent-a"},
                    }))

    def test_shared_map_does_not_capture_host_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "map.json").write_text(json.dumps({"sandboxes": {
                "00000000-0000-4000-8000-000000000001": {"consumer_id": "42", "sandbox_name": "agent-a"}}}))
            config = root / "config.json"
            config.write_text(json.dumps({"identity_map":"map.json", "sources":{
                "falco":{"path":"events", "redis_key":"falco"},
                "openshell":{"path":"events", "redis_key":"openshell"}}}))
            _, (host, sandbox) = shipper.load_config(config)
            self.assertEqual(shipper.normalize(host, {})["identity_source"], "unknown")
            self.assertIsNone(shipper.normalize(sandbox, {"device":{"container":{"uid":"reused", "name":"agent-a"}}}))
            self.assertEqual(shipper.normalize(sandbox, {"unmapped":{"sandbox_id":"00000000-0000-4000-8000-000000000001"}})["agent"]["id"], "42")

    def test_consumer_id_must_be_numeric_rec_id(self):
        for value in ("", "0", "042", "agent-7", "-1", "1" * 20, "１２",
                      "9223372036854775808"):
            self.assertFalse(shipper.valid_consumer_id(value), value)
        for value in ("1", "42", "9223372036854775807"):
            self.assertTrue(shipper.valid_consumer_id(value), value)

    def test_unmapped_sandbox_cannot_self_assign(self):
        source = shipper.Source("openshell", Path("none"), "queue")
        self.assertIsNone(shipper.normalize(source, {"consumer_id":"42"}))

    def test_load_config(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"sources": {
                "suricata": {"path": "/tmp/eve.json", "redis_key": "log_suri",
                             "event_types": ["tls", "flow"]}}}), encoding="utf-8")
            document, sources = shipper.load_config(config)
            self.assertEqual(document["sources"]["suricata"]["redis_key"], "log_suri")
            self.assertEqual(sources[0].event_types, {"tls", "flow"})


if __name__ == "__main__":
    unittest.main()
