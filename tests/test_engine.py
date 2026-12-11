"""Unit tests for the rule engine (run: python -m unittest tests.test_engine)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mini_wazuh import protocol
from mini_wazuh.manager.engine import RuleEngine
from mini_wazuh.protocol import encode, decode


def log_event(text, agent="test-agent"):
    return {"type": "log", "agent": agent, "data": text}


class TestEngine(unittest.TestCase):
    def setUp(self):
        self.engine = RuleEngine()   # fresh counters for every test

    def test_single_auth_failure(self):
        alerts = self.engine.analyze(log_event("Failed password for admin from 10.0.0.8"))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"]["id"], 100004)

    def test_brute_force_needs_frequency(self):
        # rule 100005: 3 matches within 60s
        alerts = self.engine.analyze(log_event("Failed password for admin from 10.0.0.8"))
        self.assertFalse(any(a["rule"]["id"] == 100005 for a in alerts))
        self.engine.analyze(log_event("Failed password for admin from 10.0.0.8"))
        alerts = self.engine.analyze(log_event("Failed password for admin from 10.0.0.8"))
        bf = [a for a in alerts if a["rule"]["id"] == 100005]
        self.assertEqual(len(bf), 1)
        self.assertEqual(bf[0]["rule"]["response"], "block_ip")

    def test_no_false_positive(self):
        self.assertEqual(self.engine.analyze(log_event("service started ok")), [])

    def test_generic_error_word(self):
        alerts = self.engine.analyze(log_event("error: disk full"))
        self.assertTrue(any(a["rule"]["id"] == 100006 for a in alerts))

    def test_frequency_per_agent_isolated(self):
        self.engine.analyze(log_event("Failed password for root from 10.0.0.8", agent="agent-1"))
        self.engine.analyze(log_event("Failed password for root from 10.0.0.8", agent="agent-1"))
        alerts = self.engine.analyze(log_event("Failed password for root from 10.0.0.8", agent="agent-2"))
        self.assertFalse(any(a["rule"]["id"] == 100005 for a in alerts))

    def test_error_burst_needs_three_within_window(self):
        # rule 100007: 3 'error' lines within 30s
        for _ in range(2):
            alerts = self.engine.analyze(log_event("error: connection reset"))
            self.assertFalse(any(a["rule"]["id"] == 100007 for a in alerts))
        alerts = self.engine.analyze(log_event("error: connection reset"))
        self.assertEqual(len(alerts), 2)   # 100006 (single) + 100007 (burst)
        burst = [a for a in alerts if a["rule"]["id"] == 100007]
        self.assertEqual(burst[0]["rule"]["level"], 8)

    def test_reload_resets_counters(self):
        self.engine.analyze(log_event("Failed password for root from 10.0.0.8"))
        self.engine.analyze(log_event("Failed password for root from 10.0.0.8"))
        self.engine.load_rules()
        alerts = self.engine.analyze(log_event("Failed password for root from 10.0.0.8"))
        self.assertFalse(any(a["rule"]["id"] == 100005 for a in alerts))

    def test_cross_agent_correlation(self):
        # rule 100008 counts failures from ALL agents together (6 in 120s)
        for agent in ("agent-1", "agent-2", "agent-3", "agent-1", "agent-2"):
            alerts = self.engine.analyze(log_event("Failed password for root from 10.0.0.8", agent=agent))
            self.assertFalse(any(a["rule"]["id"] == 100008 for a in alerts))
        # 6th failure, on yet another agent -> distributed attack detected
        alerts = self.engine.analyze(log_event("Failed password for root from 10.0.0.8", agent="agent-3"))
        self.assertTrue(any(a["rule"]["id"] == 100008 for a in alerts))

    def test_mitre_tag_passthrough(self):
        alerts = self.engine.analyze(log_event("Failed password for admin from 10.0.0.8"))
        self.assertEqual(alerts[0]["rule"]["mitre"]["id"], "T1110")
        alerts = self.engine.analyze(log_event("service started ok"))
        self.assertEqual(alerts, [])


class TestProtocol(unittest.TestCase):
    def test_round_trip(self):
        for plain in [b"hello", os.urandom(1), os.urandom(5000)]:
            self.assertEqual(decode(encode(plain)), plain)

    def test_xor_round_trip(self):
        for plain in [b"hello", os.urandom(4096)]:
            self.assertEqual(decode(encode(plain, mode="xor")), plain)

    @unittest.skipUnless(protocol.HAS_AES, "cryptography not installed")
    def test_aes_round_trip_and_frame_version(self):
        blob = encode(b"top secret", mode="aes")
        self.assertEqual(blob[0:1], b"\x02")
        self.assertEqual(decode(blob), b"top secret")

    def test_tamper_detected(self):
        for mode in ("xor", "aes"):
            if mode == "aes" and not protocol.HAS_AES:
                continue
            blob = bytearray(encode(b"secret message", mode=mode))
            blob[35] ^= 0xFF          # flip one ciphertext bit
            with self.assertRaises(Exception):
                decode(bytes(blob))


class TestRulesReload(unittest.TestCase):
    def test_reload_picks_up_file_changes_and_keeps_disabled(self):
        tmp = tempfile.mkdtemp(prefix="mw_rules_")
        path = os.path.join(tmp, "rules.json")
        rule_a = {"id": 1, "level": 3, "name": "alpha", "applies_to": "log",
                  "pattern": "alpha", "description": "d"}
        with open(path, "w", encoding="utf-8") as f:
            json.dump([rule_a], f)
        engine = RuleEngine(rules_file=path, disabled={1})
        self.assertEqual(engine.analyze(log_event("alpha")), [])  # disabled

        rule_b = {"id": 2, "level": 4, "name": "beta", "applies_to": "log",
                  "pattern": "alpha", "description": "d"}
        with open(path, "w", encoding="utf-8") as f:
            json.dump([rule_a, rule_b], f)
        engine.load_rules()
        alerts = engine.analyze(log_event("alpha"))
        self.assertEqual([a["rule"]["id"] for a in alerts], [2])
        self.assertIsInstance(engine.rules_mtime(), float)


class TestDisabledAndTester(unittest.TestCase):
    def test_disabled_rule_is_loaded_but_never_fires(self):
        engine = RuleEngine(disabled={100004})
        alerts = engine.analyze(log_event("Failed password for admin from 10.0.0.8"))
        self.assertFalse(any(a["rule"]["id"] == 100004 for a in alerts))
        record = [r for r in engine.rules if r["id"] == 100004][0]
        self.assertFalse(record["enabled"])

    def test_set_disabled_at_runtime(self):
        engine = RuleEngine()
        self.assertTrue(engine.analyze(log_event("Failed password for root from 10.0.0.8")))
        engine.set_disabled([100004, 100005, 100008])
        self.assertEqual(engine.analyze(log_event("Failed password for root from 10.0.0.8")), [])

    def test_tester_lists_rules_without_touching_counters(self):
        engine = RuleEngine()
        results = {r["id"]: r for r in engine.test("Failed password for root from 10.0.0.8")}
        self.assertIn(100004, results)
        self.assertIn(100005, results)
        self.assertIn("3 matches", results[100005]["note"])
        # dry-run must not push the brute-force counter
        alerts = engine.analyze(log_event("Failed password for root"))
        self.assertFalse(any(a["rule"]["id"] == 100005 for a in alerts))

    def test_tester_reports_disabled_and_no_match(self):
        engine = RuleEngine(disabled={100004})
        results = {r["id"]: r for r in engine.test("Failed password for root from 10.0.0.8")}
        self.assertEqual(results[100004]["note"], "disabled")
        self.assertEqual(engine.test("totally benign line"), [])


class TestSeverityDecay(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="mw_decay_")
        self.path = os.path.join(tmp, "rules.json")
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump([{
                "id": 500, "level": 5, "name": "noise",
                "applies_to": "log", "pattern": "noise", "description": "d",
                "decay": {"after": 3, "step": 1, "floor": 2,
                          "seconds": 60}}], f)
        self.engine = RuleEngine(rules_file=self.path)

    def _levels(self, count, agent="a1"):
        levels = []
        for _ in range(count):
            levels.extend(a["rule"]["level"] for a in
                          self.engine.analyze(log_event("noise", agent)))
        return levels

    def test_decays_after_threshold_and_respects_floor(self):
        self.assertEqual(self._levels(6), [5, 5, 5, 4, 3, 2])

    def test_decay_counter_is_per_agent(self):
        self._levels(3, agent="a1")     # a1 used up its free firings
        self.assertEqual(self._levels(1, agent="a2"), [5])

    def test_decayed_alerts_carry_original_level(self):
        for _ in range(4):
            alerts = self.engine.analyze(log_event("noise"))
        self.assertTrue(alerts[0]["rule"]["decayed"])
        self.assertEqual(alerts[0]["rule"]["original_level"], 5)

    def test_rule_tester_mentions_decay(self):
        results = {r["id"]: r for r in self.engine.test("noise")}
        self.assertIn("decays after 3", results[500]["note"])


if __name__ == "__main__":
    unittest.main()
