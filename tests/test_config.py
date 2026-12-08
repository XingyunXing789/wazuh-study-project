"""Unit tests for config loading and alert retention (unittest)."""
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mini_wazuh.config import (DEFAULT_AGENT, apply_overrides, load_config,
                               resolve_paths, save_default_config)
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

    def test_apply_overrides_ignores_none(self):
        merged = apply_overrides(DEFAULT_AGENT,
                                 {"name": "edge-2", "interval": None})
        self.assertEqual(merged["name"], "edge-2")
        self.assertEqual(merged["interval"], DEFAULT_AGENT["interval"])
        # the original defaults must stay untouched
        self.assertEqual(DEFAULT_AGENT["name"], "mini-agent-1")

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


class TestDedupAndPagination(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mw_dedup_")

    @staticmethod
    def _alert(rule_id=100004, agent="a1", data="x"):
        return {"timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "rule": {"id": rule_id, "level": 5, "name": "n",
                         "description": "d"},
                "agent": agent, "event_type": "log", "data": data}

    def test_repeated_alert_is_folded(self):
        store = Store(data_dir=self.tmp, dedup_window=60)
        store.save_alert(self._alert())
        result = store.save_alert(self._alert())
        self.assertTrue(result["deduplicated"])
        self.assertEqual(result["count"], 2)
        rows = store.list_alerts()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["count"], 2)
        # stats count events, not rows
        self.assertEqual(store.stats()["total_alerts"], 2)

    def test_dedup_disabled_when_window_zero(self):
        store = Store(data_dir=self.tmp, dedup_window=0)
        store.save_alert(self._alert())
        store.save_alert(self._alert())
        self.assertEqual(len(store.list_alerts()), 2)

    def test_different_agent_not_folded(self):
        store = Store(data_dir=self.tmp)
        store.save_alert(self._alert(agent="a1"))
        store.save_alert(self._alert(agent="a2"))
        self.assertEqual(len(store.list_alerts()), 2)

    def test_decay_metadata_round_trip(self):
        store = Store(data_dir=self.tmp, dedup_window=0)
        store.save_alert({
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "rule": {"id": 100006, "level": 4, "name": "generic_error",
                     "description": "d", "original_level": 5,
                     "decayed": True},
            "agent": "a1", "event_type": "log", "data": "error: noisy"})
        row = store.list_alerts()[0]
        self.assertEqual(row["rule"]["level"], 4)
        self.assertEqual(row["rule"]["original_level"], 5)
        self.assertTrue(row["rule"]["decayed"])

        # alerts without decay metadata report the normal level
        store.save_alert({
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "rule": {"id": 100004, "level": 5, "name": "auth_failure",
                     "description": "d"},
            "agent": "a1", "event_type": "log", "data": "failed password"})
        plain = [r for r in store.list_alerts()
                 if r["rule"]["id"] == 100004][0]
        self.assertEqual(plain["rule"]["original_level"], 5)
        self.assertFalse(plain["rule"]["decayed"])

    def test_pagination(self):
        store = Store(data_dir=self.tmp, dedup_window=0)
        for i in range(3):
            store.save_alert(self._alert(rule_id=200000 + i, data=f"d{i}"))
        page = store.list_alerts(limit=2, offset=1)
        self.assertEqual(len(page), 2)
        self.assertEqual([a["rule"]["id"] for a in page], [200001, 200000])

    def test_migration_from_old_schema(self):
        db_path = os.path.join(self.tmp, "mini_wazuh.db")
        db = sqlite3.connect(db_path)
        db.executescript(
            "CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " timestamp TEXT NOT NULL, rule_id INTEGER, rule_level INTEGER,"
            " rule_name TEXT, description TEXT, agent TEXT, event_type TEXT,"
            " data TEXT);")
        db.execute("INSERT INTO alerts(timestamp, rule_id, rule_level,"
                   " rule_name, description, agent, event_type, data)"
                   " VALUES('2026-01-01 00:00:00', 1, 3, 'n', 'd', 'a',"
                   " 'log', 'x')")
        db.commit()
        db.close()
        store = Store(data_dir=self.tmp)
        rows = store.list_alerts()
        self.assertEqual(rows[0]["count"], 1)
        self.assertEqual(rows[0]["last_seen"], "2026-01-01 00:00:00")
        self.assertIs(rows[0]["ack"], False)


class TestSearchAndAck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mw_ack_")
        self.store = Store(data_dir=self.tmp, dedup_window=0)
        self._save("Failed password for root", "web-1")
        self._save("error: disk full on /dev/sda", "db-1")

    def _save(self, data, agent):
        self.store.save_alert({
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "rule": {"id": 100004, "level": 5, "name": "auth_failure",
                     "description": "d"},
            "agent": agent, "event_type": "log", "data": data})

    def test_text_search_is_case_insensitive(self):
        rows = self.store.list_alerts(query="password")
        self.assertEqual([r["agent"] for r in rows], ["web-1"])
        rows = self.store.list_alerts(query="DB-1")
        self.assertEqual([r["agent"] for r in rows], ["db-1"])

    def test_ack_flow_and_unacked_stat(self):
        self.assertEqual(self.store.stats()["unacked"], 2)
        alert_id = self.store.list_alerts()[0]["id"]
        self.assertEqual(self.store.ack_alerts([alert_id]), 1)
        self.assertEqual(self.store.stats()["unacked"], 1)
        self.assertEqual(len(self.store.list_alerts(ack=True)), 1)
        self.assertEqual(len(self.store.list_alerts(ack=False)), 1)
        self.assertTrue(self.store.list_alerts(ack=True)[0]["ack"])

    def test_ack_empty_list_is_noop(self):
        self.assertEqual(self.store.ack_alerts([]), 0)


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
