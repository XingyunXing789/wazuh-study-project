"""API layer tests: auth, filters, CSV export, rule tester, dashboard, purge.

Run: python -m unittest tests.test_api -v
"""
import json
import os
import socket
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mini_wazuh.api.server import start_api
from mini_wazuh.manager.engine import RuleEngine
from mini_wazuh.manager.store import Store


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mw_api_")
        cls.store = Store(data_dir=cls.tmp)
        cls.engine = RuleEngine()
        cls.port = _free_port()
        cls.srv = start_api(port=cls.port, store=cls.store, engine=cls.engine)
        with open(os.path.join(cls.tmp, "api_token.txt"), encoding="utf-8") as f:
            cls.token = f.read().strip()
        time.sleep(0.3)
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def call(self, path, method="GET", payload=None, token=True):
        data = json.dumps(payload).encode() if payload is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.base + path, data=data,
                                     method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.headers.get("Content-Type", ""), resp.read()
        except urllib.error.HTTPError as err:
            return err.code, "", b""

    def test_requires_token(self):
        status, _ctype, _body = self.call("/agents", token=False)
        self.assertEqual(status, 401)

    def test_agent_registration(self):
        status, _ctype, _body = self.call("/agents", "POST",
                                          {"name": "api-test-agent"})
        self.assertEqual(status, 201)
        _status, _ctype, body = self.call("/agents")
        names = [a["name"] for a in json.loads(body)["data"]]
        self.assertIn("api-test-agent", names)

    def test_alert_filters(self):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        for level in (3, 5, 10):
            self.store.save_alert({
                "timestamp": now,
                "rule": {"id": 900000 + level, "level": level,
                         "name": "t", "description": "d"},
                "agent": "filter-agent", "event_type": "log", "data": "x"})
        _s, _c, body = self.call("/alerts?agent=filter-agent&min_level=5")
        self.assertEqual(len(json.loads(body)["data"]), 2)
        _s, _c, body = self.call("/alerts?agent=filter-agent&level=10")
        self.assertEqual(len(json.loads(body)["data"]), 1)

    def test_alert_pagination_and_count_field(self):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        for i in range(3):
            self.store.save_alert({
                "timestamp": now,
                "rule": {"id": 800000 + i, "level": 4,
                         "name": "p", "description": "d"},
                "agent": "page-agent", "event_type": "log",
                "data": f"page-{i}"})
        _s, _c, body = self.call("/alerts?agent=page-agent&limit=2&offset=1")
        data = json.loads(body)["data"]
        self.assertEqual(len(data), 2)
        self.assertIn("count", data[0])
        self.assertEqual(data[0]["count"], 1)

    def test_text_search_and_ack(self):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        self.store.save_alert({
            "timestamp": now,
            "rule": {"id": 700001, "level": 6, "name": "needle",
                     "description": "d"},
            "agent": "search-agent", "event_type": "log",
            "data": "unique-needle-123"})
        _s, _c, body = self.call("/alerts?q=unique-needle-123")
        data = json.loads(body)["data"]
        self.assertEqual(len(data), 1)
        alert_id = data[0]["id"]

        _s, _c, body = self.call("/alerts/ack", "POST", {"ids": [alert_id]})
        self.assertIn("acknowledged", json.loads(body)["data"])

        _s, _c, body = self.call("/alerts?q=unique-needle-123&ack=1")
        self.assertEqual(len(json.loads(body)["data"]), 1)

    def test_csv_export(self):
        _status, ctype, body = self.call("/alerts/export")
        self.assertIn("text/csv", ctype)
        self.assertTrue(body.decode().startswith("timestamp,rule_id,level"))

    def test_rule_tester(self):
        _status, _ctype, body = self.call("/rules/test", "POST",
                                          {"text": "Failed password for root from 10.0.0.8"})
        ids = {r["id"] for r in json.loads(body)["data"]}
        self.assertIn(100004, ids)
        self.assertIn(100005, ids)

    def test_dashboard_injects_token(self):
        with urllib.request.urlopen(self.base + "/", timeout=5) as resp:
            html = resp.read().decode()
        self.assertIn(self.token, html)
        self.assertNotIn("__API_TOKEN__", html)

    def test_purge_old_alerts(self):
        self.store.save_alert({
            "timestamp": "2000-01-01 00:00:00",
            "rule": {"id": 1, "level": 1, "name": "old", "description": "d"},
            "agent": "purge-agent", "event_type": "log", "data": "x"})
        status, _ctype, body = self.call("/alerts/purge", "POST", {"days": 1})
        self.assertEqual(status, 200)
        self.assertIn("purged", json.loads(body)["data"])


if __name__ == "__main__":
    unittest.main()
