"""Remoted: TCP server that receives events from agents.

Real code: src/remoted/ — listens on port 1514, decrypts agent traffic
and forwards events to the analysis engine. Here we keep port 1514 and
JSON lines instead of the encrypted protocol.
"""
import json
import socket
import threading

from .engine import RuleEngine
from .store import Store


class RemotedServer:
    """Accepts agent connections, feeds events to the engine, stores alerts."""

    def __init__(self, host="127.0.0.1", port=1514, store=None, engine=None):
        self.host = host
        self.port = port
        self.store = store or Store()
        self.engine = engine or RuleEngine()

    def _handle_client(self, conn, addr):
        """Read JSON lines from one agent connection until it closes."""
        conn.settimeout(300)
        try:
            buf = b""
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if not line.strip():
                        continue
                    self._process_event(json.loads(line.decode("utf-8")))
        except (socket.timeout, ConnectionError, json.JSONDecodeError) as e:
            print(f"[remoted] connection {addr} ended: {e}")
        finally:
            conn.close()

    def _process_event(self, event):
        agent = event.get("agent", "unknown")
        # Agents are auto-registered on their first event (simple enrollment).
        self.store.register_agent(agent)
        for alert in self.engine.analyze(event):
            self.store.save_alert(alert)
            print(f"[remoted] ALERT level {alert['rule']['level']}: "
                  f"{alert['rule']['name']} (agent={agent})")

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
