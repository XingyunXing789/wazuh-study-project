"""Remoted: TCP server that receives encrypted events from agents.

Real code: src/remoted/ — listens on port 1514, decrypts agent traffic
and forwards events to the analysis engine.

New in v2:
  - uses mini_wazuh/protocol.py (framed + 'encrypted' messages)
  - heartbeats refresh agent last_seen (offline detection)
  - inventory events go to the vulnerability detector
  - alerts with a "response" trigger the active-response module
"""
import json
import socket
import threading

from .. import protocol
from .active_response import ActiveResponse
from .engine import RuleEngine
from .store import Store
from .vuln import VulnDetector

FEED_FILE = __import__("os").path.join(
    __import__("os").path.dirname(__import__("os").path.abspath(__file__)),
    "..", "ruleset", "vuln_feed.json")


class RemotedServer:
    """Accepts agent connections, feeds events to the engine, stores alerts."""

    def __init__(self, host="127.0.0.1", port=1514, store=None, engine=None,
                 vuln=None, ar=None):
        self.host = host
        self.port = port
        self.store = store or Store()
        self.engine = engine or RuleEngine()
        self.vuln = vuln or VulnDetector(FEED_FILE)
        self.ar = ar or ActiveResponse(self.store.data_dir)

    def _handle_client(self, conn, addr):
        """Read framed protocol messages from one agent until it closes."""
        conn.settimeout(300)
        try:
            while True:
                plain = protocol.recv(conn)
                self._process_event(json.loads(plain.decode("utf-8")))
        except (socket.timeout, ConnectionError, ValueError,
                json.JSONDecodeError) as e:
            print(f"[remoted] connection {addr} ended: {e}")
        finally:
            conn.close()

    def _fire(self, alert):
        """Store, log and (if configured) actively respond to one alert."""
        self.store.save_alert(alert)
        print(f"[remoted] ALERT level {alert['rule']['level']}: "
              f"{alert['rule']['name']} (agent={alert['agent']})")
        self.ar.execute(alert)

    def _process_event(self, event):
        agent = event.get("agent", "unknown")
        etype = event.get("type", "log")

        # Every event acts as a heartbeat and auto-enrolls new agents.
        self.store.register_agent(agent)

        if etype == "heartbeat":
            return  # nothing else to do

        if etype == "inventory":
            packages = json.loads(event["data"])["packages"]
            for alert in self.vuln.check(agent, packages):
                self._fire(alert)
            return

        # log / integrity events go through the rule engine
        for alert in self.engine.analyze(event):
            self._fire(alert)

    def start(self):
        """Start listening in a background thread (like the real daemon)."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(5)
        threading.Thread(target=self._accept_loop, args=(srv,), daemon=True).start()
        print(f"[remoted] listening on {self.host}:{self.port}")

    def _accept_loop(self, srv):
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=self._handle_client, args=(conn, addr),
                             daemon=True).start()
