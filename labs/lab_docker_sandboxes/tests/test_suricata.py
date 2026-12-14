import json
from pathlib import Path
import tempfile
import unittest

from verify_suricata import FIXTURE_ATTEMPTS, FIXTURE_SOURCE_IP, verify_suricata


class SuricataEvidenceTests(unittest.TestCase):
    def setUp(self):
        fixture = Path(__file__).resolve().parents[1] / "fixtures/suricata-eve.jsonl"
        self.records = [json.loads(line) for line in fixture.read_text(encoding="utf-8").splitlines()]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.eve = Path(directory.name) / "eve.jsonl"

    def verify(self):
        self.eve.write_text("\n".join(map(json.dumps, self.records)), encoding="utf-8")
        return verify_suricata(self.eve, "example.com", "example.invalid", FIXTURE_SOURCE_IP, FIXTURE_ATTEMPTS)

    def test_allowed_tls_matches_one_flow(self):
        result = self.verify()
        self.assertEqual(result["allowed_flow_ids"], [102])
        self.assertEqual(result["dns"], ["example.com"])

    def test_stale_tls_cannot_match(self):
        self.records[1]["timestamp"] = "2026-12-12T07:00:00Z"
        with self.assertRaisesRegex(AssertionError, "No outbound EVE flow"):
            self.verify()

    def test_unrelated_or_missing_flow_cannot_match(self):
        for remove in (False, True):
            with self.subTest(remove=remove):
                self.records[2]["flow_id"] = 104
                if remove:
                    self.records = self.records[:2]
                with self.assertRaisesRegex(AssertionError, "No outbound EVE flow"):
                    self.verify()

    def test_mixed_case_denied_dns_name_is_detected(self):
        self.records[0]["dns"]["queries"].append({"rrname": "EXAMPLE.INVALID."})
        with self.assertRaisesRegex(AssertionError, "Denied host appeared"):
            self.verify()

    def test_other_egress_source_cannot_match_allowed_flow(self):
        self.records[1]["src_ip"] = "192.0.2.11"
        with self.assertRaisesRegex(AssertionError, "No outbound EVE flow"):
            self.verify()
