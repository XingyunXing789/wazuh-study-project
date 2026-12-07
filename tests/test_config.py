"""Unit tests for config loading and alert retention (unittest)."""
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mini_wazuh.config import (DEFAULT_AGENT, load_config, resolve_paths,
                               save_default_config)
from mini_wazuh.manager.store import Store


class TestConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mw_conf_")

    def _write(self, payload):
        path = os.path.join(self.tmp, "agent.conf.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        return path

    def test_missing_file_returns_defaults(self):
        cfg = load_config(os.path.join(self.tmp, "nope.json"),
                          DEFAULT_AGENT, "agent")
        self.assertEqual(cfg["name"], DEFAULT_AGENT["name"])
        self.assertEqual(cfg["manager_port"], 1514)

    def test_partial_override_merges_with_defaults(self):
        path = self._write({"agent": {"name": "edge-07", "interval": 2}})
        cfg = load_config(path, DEFAULT_AGENT, "agent")
        self.assertEqual(cfg["name"], "edge-07")
        self.assertEqual(cfg["interval"], 2)
        # untouched keys keep their default
        self.assertEqual(cfg["manager_host"], "127.0.0.1")
        self.assertEqual(cfg["ignore_patterns"], ["*.tmp"])

    def test_unknown_key_rejected_with_helpful_message(self):
        path = self._write({"agent": {"watch_dir": "typo"}})
        with self.assertRaises(ValueError) as ctx:
            load_config(path, DEFAULT_AGENT, "agent")
        self.assertIn("watch_dir", str(ctx.exception))
        self.assertIn("valid keys", str(ctx.exception).lower())

    def test_invalid_json_rejected(self):
        path = os.path.join(self.tmp, "broken.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write("{not json")
        with self.assertRaises(ValueError):
            load_config(path, DEFAULT_AGENT, "agent")

    def test_resolve_paths_makes_absolute(self):
        cfg = dict(DEFAULT_AGENT)
        cfg["watch_dirs"] = ["mini_wazuh/watched"]
        cfg["key_file"] = "mini_wazuh/data/agent_key.json"
        resolved = resolve_paths(cfg, self.tmp)
        self.assertTrue(os.path.isabs(resolved["watch_dirs"][0]))
        self.assertTrue(resolved["watch_dirs"][0].startswith(self.tmp))
        self.assertTrue(os.path.isabs(resolved["key_file"]))

    def test_save_default_config_round_trip(self):
        path = os.path.join(self.tmp, "agent.conf.json")
        save_default_config(path, DEFAULT_AGENT, "agent")
        cfg = load_config(path, DEFAULT_AGENT, "agent")
        self.assertEqual(cfg["name"], DEFAULT_AGENT["name"])


class TestRetention(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mw_ret_")
        self.store = Store(data_dir=self.tmp)

    @staticmethod
    def _alert(rule_id, level, timestamp, agent="a1"):
        return {"timestamp": timestamp,
                "rule": {"id": rule_id, "level": level, "name": f"r{rule_id}",
                         "description": "test"},
                "agent": agent, "event_type": "log", "data": "x"}

    def test_purge_removes_only_old_alerts(self):
        old = "2000-01-01 00:00:00"
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        self.store.save_alert(self._alert(100001, 3, old))
        self.store.save_alert(self._alert(100002, 5, now))
        removed = self.store.purge_alerts(30)
        self.assertEqual(removed, 1)
        remaining = self.store.list_alerts()
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]["rule"]["id"], 100002)

    def test_purge_keeps_everything_when_zero_days(self):
        # keep_days=0 -> cutoff is "now", nothing older than now except
        # timestamps strictly before this second — insert slightly old one
        self.store.save_alert(self._alert(100001, 3, "2000-01-01 00:00:00"))
        self.assertEqual(self.store.purge_alerts(0), 1)


class TestTacticAnalytics(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mw_ana_")
        self.store = Store(data_dir=self.tmp)
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        for rule_id in (100004, 100004, 100002):
            self.store.save_alert({
                "timestamp": now,
                "rule": {"id": rule_id, "level": 5, "name": "x",
                         "description": "x"},
                "agent": "a1", "event_type": "log", "data": "x"})

    def test_by_tactic_maps_rule_ids(self):
        ana = self.store.analytics({100004: "Credential Access"})
        self.assertEqual(ana["by_tactic"]["Credential Access"], 2)
        self.assertEqual(ana["by_tactic"]["Unmapped"], 1)

    def test_per_minute_has_60_buckets(self):
        ana = self.store.analytics({})
        self.assertEqual(len(ana["per_minute"]), 60)
        self.assertEqual(sum(p["count"] for p in ana["per_minute"]), 3)


if __name__ == "__main__":
    unittest.main()
