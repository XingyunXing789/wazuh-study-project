"""Tests for the decode stage: raw strings -> structured fields."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mini_wazuh.manager import decoders
from mini_wazuh.manager.engine import RuleEngine

RULES = [
    {"id": 1, "level": 5, "name": "sshd_fail", "applies_to": "log",
     "pattern": "(?i)failed password", "fields": {"program": "sshd"},
     "description": "d"},
    {"id": 2, "level": 3, "name": "any_fail", "applies_to": "log",
     "pattern": "(?i)failed password", "description": "d"},
]


def log_event(text, agent="a1"):
    return {"type": "log", "agent": agent, "data": text}


class TestDecoders(unittest.TestCase):
    def test_sshd_line_extracts_fields(self):
        ev = decoders.decode_event(log_event(
            "Failed password for invalid user admin from 10.0.0.8 port 22"))
        self.assertEqual(ev["decoded"]["program"], "sshd")
        self.assertEqual(ev["decoded"]["user"], "admin")
        self.assertEqual(ev["decoded"]["srcip"], "10.0.0.8")

    def test_syslog_prefix_fallback(self):
        ev = decoders.decode_event(log_event("nginx[42]: upstream error"))
        self.assertEqual(ev["decoded"]["program"], "nginx")
        self.assertEqual(ev["decoded"]["decoder"], "syslog_default")

    def test_plain_line_is_unknown(self):
        ev = decoders.decode_event(log_event("just some text"))
        self.assertEqual(ev["decoded"]["program"], "unknown")

    def test_non_log_events_untouched(self):
        ev = decoders.decode_event({"type": "integrity", "agent": "a1",
                                    "data": "{}"})
        self.assertNotIn("decoded", ev)


class TestFieldMatching(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="mw_fields_")
        path = os.path.join(tmp, "rules.json")
        import json
        with open(path, "w", encoding="utf-8") as f:
            json.dump(RULES, f)
        self.engine = RuleEngine(rules_file=path)

    def test_field_rule_fires_on_decoded_program(self):
        alerts = self.engine.analyze(log_event(
            "Failed password for root from 1.2.3.4"))
        self.assertEqual({a["rule"]["id"] for a in alerts}, {1, 2})

    def test_field_rule_skips_other_programs(self):
        # same text, but no sshd decoder matched (no srcip pattern) ->
        # program stays "unknown" -> rule 1 must NOT fire
        alerts = self.engine.analyze(log_event("failed password maybe?"))
        self.assertEqual([a["rule"]["id"] for a in alerts], [2])

    def test_tester_decodes_too(self):
        results = {r["id"]: r for r in self.engine.test(
            "Failed password for root from 1.2.3.4")}
        self.assertIn(1, results)
        self.assertIn(2, results)


class TestDecodedPersistence(unittest.TestCase):
    def test_store_round_trips_decoded_fields(self):
        import time as _time
        from mini_wazuh.manager.store import Store
        store = Store(data_dir=tempfile.mkdtemp(prefix="mw_dstore_"))
        store.save_alert({
            "timestamp": _time.strftime("%Y-%m-%d %H:%M:%S"),
            "rule": {"id": 100004, "level": 5, "name": "auth_failure",
                     "description": "d"},
            "agent": "a1", "event_type": "log", "data": "failed password",
            "decoded": {"decoder": "sshd_auth", "program": "sshd",
                        "user": "root", "srcip": "10.0.0.8"}})
        row = store.list_alerts()[0]
        self.assertEqual(row["decoded"]["program"], "sshd")
        self.assertEqual(row["decoded"]["srcip"], "10.0.0.8")

        # alerts without decode metadata come back with decoded=None
        store.save_alert({
            "timestamp": _time.strftime("%Y-%m-%d %H:%M:%S"),
            "rule": {"id": 100001, "level": 3, "name": "file_added",
                     "description": "d"},
            "agent": "a1", "event_type": "integrity", "data": "{}"})
        other = [r for r in store.list_alerts()
                 if r["rule"]["id"] == 100001][0]
        self.assertIsNone(other["decoded"])


if __name__ == "__main__":
    unittest.main()
