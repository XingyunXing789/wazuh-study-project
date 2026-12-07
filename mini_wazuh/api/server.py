"""REST API + web dashboard.

Real code: api/ (connexion/Flask app) + framework/ (Python business
logic that talks to the daemons over unix sockets). Real Wazuh listens
on port 55000 — we do the same.

Endpoints:
  GET  /               -> web dashboard (api/dashboard.html)
  GET  /stats          -> counters for the dashboard
  GET  /agents         -> agent list with online/offline status
  GET  /alerts?limit=N -> most recent alerts
  GET  /rules          -> loaded detection rules
  POST /agents         -> manual agent registration
  POST /rules/reload   -> reload ruleset from disk
"""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from ..manager.engine import RuleEngine
from ..manager.store import Store

DASHBOARD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "dashboard.html")


class ApiHandler(BaseHTTPRequestHandler):
    store: Store = None          # injected by start_api()
    engine: RuleEngine = None

    def _send(self, code, payload, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else \
            json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        route = parsed.path.rstrip("/") or "/"
        if route == "/":
            with open(DASHBOARD_FILE, "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif route == "/agents":
            self._send(200, {"data": self.store.list_agents()})
        elif route == "/alerts":
            limit = int(parse_qs(parsed.query).get("limit", ["100"])[0])
            self._send(200, {"data": self.store.list_alerts(limit)})
        elif route == "/rules":
            self._send(200, {"data": self.engine.rules})
        elif route == "/stats":
            self._send(200, self.store.stats())
        elif route == "/analytics":
            self._send(200, self.store.analytics())
        else:
            self._send(404, {"error": f"unknown route {route}"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/agents":
            agent = self.store.register_agent(body.get("name", "unknown"),
                                              body.get("ip", "127.0.0.1"))
            self._send(201, {"data": agent})
        elif self.path == "/rules/reload":
            self.engine.load_rules()
            self._send(200, {"data": f"{len(self.engine.rules)} rules loaded"})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, *args):  # silence default request logging
        pass


def start_api(host="127.0.0.1", port=55000, store=None, engine=None):
    """Start the API in a background thread, like the wazuh-apid service."""
    ApiHandler.store = store or Store()
    ApiHandler.engine = engine or RuleEngine()
    srv = ThreadingHTTPServer((host, port), ApiHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[api] listening on http://{host}:{port}  "
          f"(/ = dashboard, /agents /alerts /rules /stats)")
    return srv
