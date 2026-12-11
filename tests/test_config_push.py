"""Tests for centralized config push (shared agent.conf)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mini_wazuh.agent.client_agent import MiniAgent
from mini_wazuh.manager.remoted import RemotedServer


class TestSharedConfigReading(unittest.TestCase):
    def test_reads_dict_from_file(self):
        tmp = tempfile.mkdtemp(prefix="mw_shared_")
        path = os.path.join(tmp, "agent.conf.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"interval": 4, "ignore_patterns": ["*.tmp"]}, f)
        srv = RemotedServer(port=0, data_dir=tmp, on_event=lambda e: None,
                            shared_config_file=path)
        self.assertEqual(srv._read_shared_config()["interval"], 4)

    def test_missing_file_yields_empty(self):
        tmp = tempfile.mkdtemp(prefix="mw_shared_")
        srv = RemotedServer(port=0, data_dir=tmp, on_event=lambda e: None,
                            shared_config_file=os.path.join(tmp, "nope.json"))
        self.assertEqual(srv._read_shared_config(), {})

    def test_corrupt_file_yields_empty(self):
        tmp = tempfile.mkdtemp(prefix="mw_shared_")
        path = os.path.join(tmp, "agent.conf.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write("{not json")
        srv = RemotedServer(port=0, data_dir=tmp, on_event=lambda e: None,
                            shared_config_file=path)
        self.assertEqual(srv._read_shared_config(), {})


class TestApplyPushedConfig(unittest.TestCase):
    def _agent(self):
        tmp = tempfile.mkdtemp(prefix="mw_push_")
        return MiniAgent("push-test", watch_dirs=[tmp], log_files=[],
                         key_file=os.path.join(tmp, "k.json"))

    def test_interval_and_patterns_applied(self):
        agent = self._agent()
        agent.apply_pushed_config({"interval": 4,
                                   "ignore_patterns": ["*.tmp"]})
        self.assertEqual(agent._pushed_interval, 4.0)
        self.assertEqual(agent.syscheck.ignore_patterns, ["*.tmp"])

    def test_unknown_and_invalid_keys_ignored(self):
        agent = self._agent()
        agent.apply_pushed_config({"watch_dirs": ["/etc"], "interval": -5,
                                   "ignore_patterns": "bad"})
        self.assertIsNone(agent._pushed_interval)
        self.assertEqual(agent.syscheck.ignore_patterns, [])

    def test_non_dict_config_ignored(self):
        agent = self._agent()
        agent.apply_pushed_config([1, 2])
        self.assertIsNone(agent._pushed_interval)


if __name__ == "__main__":
    unittest.main()
