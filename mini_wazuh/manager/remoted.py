"""Remoted: TCP server that receives encrypted events from agents.

Real code: src/remoted/ + src/os_auth/ — the manager listens on port
1514, identifies agents by their per-agent keys, and the auth service
issues new keys at enrollment.

Our flow (os_auth lite):
  1. A fresh agent connects and sends {"type": "enroll", ...} encrypted
     with the shared bootstrap key.
  2. The manager generates a unique random key for that agent, persists
     it to data/agent_keys.json, and replies (still over the bootstrap
     key).
  3. From then on, every message from that agent must carry a valid HMAC
     under its own key — the manager identifies the sender by which key
     verifies, and rejects identity mismatches (agent spoofing).
"""
import json
import os
import secrets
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
        self.keys_file = os.path.join(self.store.data_dir, "agent_keys.json")
        self._keys = {}          # {agent_name: hex_key}
        self._key_owner = {}     # {hex_key: agent_name}
        self._load_keys()

    # ---------- per-agent key registry ----------
    def _load_keys(self):
        if os.path.exists(self.keys_file):
            with open(self.keys_file, "r", encoding="utf-8") as f:
                self._keys = json.load(f)
            self._key_owner = {k: a for a, k in self._keys.items()}

    def _save_keys(self):
        with open(self.keys_file, "w", encoding="utf-8") as f:
            json.dump(self._keys, f, indent=2)

    def _enroll(self, conn, msg, addr):
        """Issue a unique key to a new agent (like wazuh-authd)."""
        agent = msg.get("agent", "unknown")
        new_key = secrets.token_hex(16)
        self._keys[agent] = new_key
        self._key_owner[new_key] = agent
        self._save_keys()
        self.store.register_agent(agent)
        protocol.send(conn,
                      (json.dumps({"type": "enroll_ok", "agent": agent,
                                   "key": new_key}) + "\n").encode("utf-8"),
                      key=protocol.KEY)
        print(f"[remoted] enrolled agent '{agent}' ({addr[0]}) — issued unique key")

    # ---------- network loop ----------
    def _handle_client(self, conn, addr):
        """Read framed protocol messages from one agent until it closes."""
        conn.settimeout(300)
        try:
            while True:
                plain, key = protocol.recv_with_keys(
                    conn, list(set(list(self._keys.values()) + [protocol.KEY])))
                msg = json.loads(plain.decode("utf-8"))
                if msg.get("type") == "enroll":
                    self._enroll(conn, msg, addr)
                    continue
                # identity check: the key must belong to the claimed agent
                owner = self._key_owner.get(key)
                if owner and owner != msg.get("agent"):
                    print(f"[remoted] SECURITY: key belongs to '{owner}' but "
                          f"message claims agent '{msg.get('agent')}' — dropping")
                    break
                self._process_event(msg)
        except (socket.timeout, ConnectionError, ValueError,
                json.JSONDecodeError) as e:
            print(f"[remoted] connection {addr} ended: {e}")
        finally:
            conn.close()

    def _fire(self, alert):
        """Store, log and (if configured) actively respond to one alert."""
        result = self.store.save_alert(alert)
        suffix = (f" [duplicate x{result['count']}]"
                  if result.get("deduplicated") else "")
        print(f"[remoted] ALERT level {alert['rule']['level']}: "
              f"{alert['rule']['name']} (agent={alert['agent']}){suffix}")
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
        print(f"[remoted] listening on {self.host}:{self.port} "
              f"({len(self._keys)} enrolled agent keys loaded)")

    def _accept_loop(self, srv):
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=self._handle_client, args=(conn, addr),
                             daemon=True).start()
