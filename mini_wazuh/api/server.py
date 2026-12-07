"""REST API + web dashboard, protected by a token.

Real code: api/ (connexion/Flask app) + framework/ security/RBAC (real
Wazuh uses JWT logins and role-based access). Our lite version:
on startup the manager generates a random token and saves it to
data/api_token.txt; every API call must send
    Authorization: Bearer <token>
The dashboard gets the token injected automatically when served at /.

Endpoints:
  GET  /                        -> web dashboard (token auto-injected)
  GET  /stats                   -> counters
  GET  /analytics               -> chart data
  GET  /agents                  -> agents
  GET  /alerts?limit=N&offset=O&level=L&min_level=M&agent=NAME&q=TEXT&ack=0|1
  GET  /alerts/export?format=csv&limit=N  -> CSV download (same filters)
  GET  /rules                   -> loaded rules (with enabled flag)
  POST /agents                  -> manual registration
  POST /rules/reload            -> reload ruleset
  POST /alerts/purge {"days"}   -> retention cleanup
  POST /alerts/ack {"ids": []}  -> mark alerts acknowledged
  POST /rules/test {"text": ...}-> dry-run rule tester (counters untouched)
"""
import csv
import io
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from ..manager.engine import RuleEngine
from ..manager.store import Store

DASHBOARD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "dashboard.html")


def _load_or_create_token(data_dir):
    """Persistent per-installation API token (framework/security lite)."""
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, "api_token.txt")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            token = f.read().strip()
        if token:
            return token
    token = secrets.token_hex(16)
    with open(path, "w", encoding="utf-8") as f:
        f.write(token)
    return token


class ApiHandler(BaseHTTPRequestHandler):
    store: Store = None          # injected by start_api()
    engine: RuleEngine = None
    token: str = ""

    def _send(self, code, payload, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else \
            json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        return self.headers.get("Authorization") == f"Bearer {self.token}"

    def _filter_alerts(self, q):
        limit = int(q.get("limit", ["100"])[0])
        offset = int(q.get("offset", ["0"])[0])
        query = q.get("q", [None])[0]
        ack = q.get("ack", [None])[0]
        ack_flag = None if ack is None else ack == "1"
        alerts = self.store.list_alerts(limit, offset, query=query, ack=ack_flag)
        if "level" in q:
            lvl = int(q["level"][0])
            alerts = [a for a in alerts if a["rule"]["level"] == lvl]
        if "min_level" in q:
            ml = int(q["min_level"][0])
            alerts = [a for a in alerts if a["rule"]["level"] >= ml]
        if "agent" in q:
            name = q["agent"][0]
            alerts = [a for a in alerts if name in a["agent"]]
        return alerts

    def do_GET(self):
        parsed = urlparse(self.path)
        route = parsed.path.rstrip("/") or "/"
        if route == "/":
            with open(DASHBOARD_FILE, "r", encoding="utf-8") as f:
                html = f.read().replace("__API_TOKEN__", self.token)
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            return
        if not self._authorized():
            self._send(401, {"error": "unauthorized: send header "
                             "'Authorization: Bearer <token>' "
                             "(token file: mini_wazuh/data/api_token.txt)"})
            return
        q = parse_qs(parsed.query)
        if route == "/agents":
            self._send(200, {"data": self.store.list_agents()})
        elif route == "/alerts/export":
            alerts = self._filter_alerts(q)
            self._send(200, self._alerts_csv(alerts),
                       "text/csv; charset=utf-8")
        elif route == "/alerts":
            alerts = self._filter_alerts(q)
            self._send(200, {"data": alerts, "count": len(alerts)})
        elif route == "/rules":
            self._send(200, {"data": self.engine.rules})
        elif route == "/stats":
            self._send(200, self.store.stats())
        elif route == "/analytics":
            rule_tactics = {
                r["id"]: r.get("mitre", {}).get("tactic", "Unmapped")
                for r in self.engine.rules
            }
            self._send(200, self.store.analytics(rule_tactics))
        else:
            self._send(404, {"error": f"unknown route {route}"})

    @staticmethod
    def _alerts_csv(alerts):
        """Render alerts as CSV bytes for spreadsheet export."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["timestamp", "rule_id", "level", "rule_name",
                         "agent", "event_type", "count", "last_seen",
                         "acked", "data"])
        for a in alerts:
            writer.writerow([a["timestamp"], a["rule"]["id"],
                             a["rule"]["level"], a["rule"]["name"],
                             a["agent"], a["event_type"], a["count"],
                             a.get("last_seen", a["timestamp"]),
                             1 if a.get("ack") else 0, a["data"]])
        return buf.getvalue().encode("utf-8")

    def do_POST(self):
        if not self._authorized():
            self._send(401, {"error": "unauthorized"})
            return
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/agents":
            agent = self.store.register_agent(body.get("name", "unknown"),
                                              body.get("ip", "127.0.0.1"))
            self._send(201, {"data": agent})
        elif self.path == "/rules/reload":
            self.engine.load_rules()
            self._send(200, {"data": f"{len(self.engine.rules)} rules loaded"})
        elif self.path == "/alerts/purge":
            days = int(body.get("days", 30))
            removed = self.store.purge_alerts(days)
            self._send(200, {"data": f"{removed} alerts older than {days}d purged"})
        elif self.path == "/alerts/ack":
            ids = body.get("ids", [])
            updated = self.store.ack_alerts(ids)
            self._send(200, {"data": f"{updated} alerts acknowledged"})
        elif self.path == "/rules/test":
            text = body.get("text", "")
            event_type = body.get("type", "log")
            self._send(200, {"data": self.engine.test(text, event_type)})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, *args):  # silence default request logging
        pass


def start_api(host="127.0.0.1", port=55000, store=None, engine=None):
    """Start the API in a background thread, like the wazuh-apid service."""
    ApiHandler.store = store or Store()
    ApiHandler.engine = engine or RuleEngine()
    ApiHandler.token = _load_or_create_token(ApiHandler.store.data_dir)
    srv = ThreadingHTTPServer((host, port), ApiHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[api] listening on http://{host}:{port}  "
          f"(auth token saved to {ApiHandler.store.data_dir}/api_token.txt)")
    return srv
