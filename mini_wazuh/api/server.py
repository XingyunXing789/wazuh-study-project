"""REST API to inspect agents, alerts and rules.

Real code: api/ (connexion/Flask app) + framework/ (Python business
logic that talks to the daemons over unix sockets). Real Wazuh listens
on port 55000 — we do the same.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..manager.engine import RuleEngine
from ..manager.store import Store


class ApiHandler(BaseHTTPRequestHandler):
    store: Store = None          # injected by start_api()
    engine: RuleEngine = None

    def _send(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/agents":
            self._send(200, {"data": self.store.list_agents()})
        elif self.path == "/alerts":
            self._send(200, {"data": self.store.list_alerts()})
        elif self.path == "/rules":
            self._send(200, {"data": self.engine.rules})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/agents":
            agent = self.store.register_agent(body.get("name", "unknown"))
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
          f"(try GET /agents /alerts /rules)")
    return srv
