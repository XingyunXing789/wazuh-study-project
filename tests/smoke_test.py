"""End-to-end smoke test: manager + agent + API on alternate ports.

Run:  python tests/smoke_test.py
Covers: registration, heartbeat, log rules, frequency brute-force rule,
active response blocklist, FIM event, vulnerability detection, API routes,
and the dashboard HTML endpoint.
"""
import json
import os
import sys
import tempfile
import time
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from mini_wazuh import protocol
from mini_wazuh.agent.client_agent import MiniAgent
from mini_wazuh.api.server import start_api
from mini_wazuh.manager.active_response import ActiveResponse
from mini_wazuh.manager.engine import RuleEngine
from mini_wazuh.manager.remoted import FEED_FILE, RemotedServer
from mini_wazuh.manager.store import Store
from mini_wazuh.manager.vuln import VulnDetector

PORT_REMOTE, PORT_API = 1515, 55001
tmp = tempfile.mkdtemp(prefix="mini_wazuh_test_")

store = Store(data_dir=tmp)
engine = RuleEngine()
ar = ActiveResponse(store.data_dir)
remoted = RemotedServer(port=PORT_REMOTE, store=store, engine=engine,
                        vuln=VulnDetector(FEED_FILE), ar=ar)
remoted.start()
start_api(port=PORT_API, store=store, engine=engine)
time.sleep(0.5)

agent = MiniAgent("smoke-agent", manager_port=PORT_REMOTE,
                  watch_dirs=[os.path.join(tmp, "watched")],
                  log_files=[os.path.join(tmp, "watched", "sample.log")])
agent._connect()

def send(event):
    protocol.send(agent._sock, (json.dumps(event) + "\n").encode("utf-8"))

# 1) heartbeat -> registration
send({"type": "heartbeat", "agent": "smoke-agent", "data": ""})
# 2) brute force: 3 failed passwords -> rule 100004 x3, 100005 once + blocklist
for _ in range(3):
    send({"type": "log", "agent": "smoke-agent",
          "data": "Failed password for root from 10.0.0.8"})
# 3) FIM event
send({"type": "integrity", "agent": "smoke-agent",
      "data": json.dumps({"action": "modified", "file": "test.txt",
                          "sha256": "abc", "size": 3, "mtime": 1})})
# 4) vulnerable inventory
send({"type": "inventory", "agent": "smoke-agent",
      "data": json.dumps({"packages": {"urllib3": "1.25.0", "safe-pkg": "9.9"}})})
time.sleep(1.0)

def api(path):
    with urllib.request.urlopen(f"http://127.0.0.1:{PORT_API}{path}") as r:
        body = r.read()
    return r.status, json.loads(body) if r.headers["Content-Type"].startswith("application/json") else body

status, agents = api("/agents")[0], api("/agents")[1]["data"]
_, alerts = api("/alerts?limit=100")[0], api("/alerts?limit=100")[1]["data"]
_, stats = api("/stats")[0], api("/stats")[1]
code, html = api("/")

rule_ids = sorted({a["rule"]["id"] for a in alerts})
print(f"agents registered : {[a['name'] for a in agents]}")
print(f"alert rule ids    : {rule_ids}")
print(f"stats             : {stats}")
print(f"dashboard GET /   : HTTP {code}, {len(html)} bytes")
print(f"blocklist         : {open(os.path.join(tmp, 'blocklist.txt')).read().strip()}")

assert len(agents) == 1, "agent not registered"
assert 100004 in rule_ids and 100002 in rule_ids and 100005 in rule_ids \
       and 109001 in rule_ids, f"missing expected rules: {rule_ids}"
assert stats["high_severity"] == 1, "brute-force alert not counted as high severity"
assert code == 200 and b"Mini-" in html, "dashboard not served"
assert "10.0.0.8" in open(os.path.join(tmp, "blocklist.txt")).read(), "IP not blocked"
print("SMOKE TEST PASS")
