"""End-to-end smoke test: manager + agent + API on alternate ports.

Run:  python tests/smoke_test.py
Covers: enrollment + per-agent keys, identity (spoof) rejection, log rules,
frequency brute-force rule, active response blocklist, FIM event,
vulnerability detection, API token auth, and the dashboard HTML endpoint.
"""
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from mini_wazuh import protocol
from mini_wazuh.agent.client_agent import MiniAgent
from mini_wazuh.api.server import start_api
from mini_wazuh.manager.active_response import ActiveResponse
from mini_wazuh.manager.engine import RuleEngine
from mini_wazuh.manager.pipeline import EventPipeline
from mini_wazuh.manager.remoted import RemotedServer
from mini_wazuh.manager.store import Store
from mini_wazuh.manager.vuln import FEED_FILE, VulnDetector

PORT_REMOTE, PORT_API = 1515, 55001
tmp = tempfile.mkdtemp(prefix="mini_wazuh_test_")
SHARED = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "mini_wazuh", "shared", "agent.conf.json")

store = Store(data_dir=tmp)
engine = RuleEngine()
ar = ActiveResponse(store.data_dir)
pipeline = EventPipeline(store=store, engine=engine,
                         vuln=VulnDetector(FEED_FILE), ar=ar)
remoted = RemotedServer(port=PORT_REMOTE, data_dir=tmp,
                        on_event=pipeline.handle_event,
                        on_enroll=store.register_agent,
                        shared_config_file=SHARED)
remoted.start()
start_api(port=PORT_API, store=store, engine=engine)
time.sleep(0.5)

agent = MiniAgent("smoke-agent", manager_port=PORT_REMOTE,
                  watch_dirs=[os.path.join(tmp, "watched")],
                  log_files=[os.path.join(tmp, "watched", "sample.log")],
                  key_file=os.path.join(tmp, "agent_smoke-agent_key.json"))
agent._connect()

# 1) enrollment: fresh agent receives and stores a unique key
assert agent.key == protocol.KEY, "fresh agent should start with bootstrap key"
agent.enroll()
assert agent.key != protocol.KEY, "agent did not receive a per-agent key"
with open(remoted.keys_file, "r", encoding="utf-8") as f:
    keys = json.load(f)
assert keys.get("smoke-agent") == agent.key, "manager did not persist the key"
print(f"[ok] enrollment: unique key issued and persisted "
      f"({len(keys)} agent key on file)")

# 1b) centralized config: the agent fetches the shared config after enroll
agent._send_raw({"type": "get_config", "agent": "smoke-agent", "data": ""})
cfg_reply = json.loads(protocol.recv(agent._sock, key=agent.key)
                       .decode("utf-8"))
assert cfg_reply.get("type") == "config", "manager did not serve shared config"
cfg_data = json.loads(cfg_reply.get("data") or "{}")
assert cfg_data.get("interval"), "shared config missing interval"
agent.apply_pushed_config(cfg_data)
assert agent._pushed_interval == float(cfg_data["interval"]), "pushed interval not applied"
print(f"[ok] config push: served {len(cfg_data)} keys "
      f"(interval {cfg_data['interval']}s applied)")

def send(event):
    protocol.send(agent._sock, (json.dumps(event) + "\n").encode("utf-8"),
                  key=agent.key)

# 2) per-agent-key traffic: heartbeat + brute force + FIM + vulnerable inventory
send({"type": "heartbeat", "agent": "smoke-agent", "data": ""})
for _ in range(3):
    send({"type": "log", "agent": "smoke-agent",
          "data": "Failed password for root from 10.0.0.8"})
send({"type": "integrity", "agent": "smoke-agent",
      "data": json.dumps({"action": "modified", "file": "test.txt",
                          "sha256": "abc", "size": 3, "mtime": 1})})
send({"type": "inventory", "agent": "smoke-agent",
      "data": json.dumps({"packages": {"urllib3": "1.25.0", "safe-pkg": "9.9"}})})
time.sleep(1.0)

# 3) identity check: right key, wrong claimed identity -> connection dropped
send({"type": "log", "agent": "impostor",
      "data": "Failed password for root from 10.0.0.9"})
time.sleep(0.5)

def api(path, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    req = urllib.request.Request(f"http://127.0.0.1:{PORT_API}{path}",
                                 headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read()
            ct = r.headers["Content-Type"]
            return r.status, json.loads(body) if ct.startswith("application/json") else body
    except urllib.error.HTTPError as e:
        return e.code, None

# 4) API token auth
code401, _ = api("/stats")
token = open(os.path.join(tmp, "api_token.txt"), encoding="utf-8").read().strip()
code200, stats = api("/stats", token=token)
print(f"[ok] API auth: no token -> {code401} (want 401), "
      f"good token -> {code200} (want 200)")

_, agents = api("/agents", token=token)[0], api("/agents", token=token)[1]["data"]
alerts = api("/alerts?min_level=5", token=token)[1]["data"]
code, html = api("/")
_, filtered = api("/alerts?level=10", token=token)[0], api("/alerts?level=10", token=token)[1]

rule_ids = sorted({a["rule"]["id"] for a in alerts})
print(f"agents registered : {[a['name'] for a in agents]}")
print(f"alert rule ids    : {rule_ids}")
print(f"stats             : {stats}")
print(f"dashboard GET /   : HTTP {code}, {len(html)} bytes")
print(f"blocklist         : {open(os.path.join(tmp, 'blocklist.txt')).read().strip()}")

assert code401 == 401 and code200 == 200, "API token auth broken"
assert len(agents) == 1, "agent not registered"
assert 100004 in rule_ids and 100002 in rule_ids and 100005 in rule_ids \
       and 109001 in rule_ids, f"missing expected rules: {rule_ids}"
assert all(a["agent"] == "smoke-agent" for a in alerts), \
       "impostor event was accepted (identity check failed)"
assert all(a["rule"]["level"] >= 5 for a in filtered["data"]), "min_level filter broken"
assert stats["high_severity"] == 1, "brute-force alert not counted as high severity"
assert code == 200 and b"Mini-" in html, "dashboard not served"
assert "10.0.0.8" in open(os.path.join(tmp, "blocklist.txt")).read(), "IP not blocked"
print("SMOKE TEST PASS")
