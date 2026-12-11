"""Remoted: TCP server that receives encrypted events from agents.

Real code: src/remoted/ + src/os_auth/ — the manager listens on port
1514, identifies agents by their per-agent keys, and the auth service
issues new keys at enrollment.

This module is TRANSPORT ONLY. It knows nothing about rules, alerts,
storage or active response — it only:
  1. accepts connections and reads framed protocol messages,
  2. owns identity: enrollment + the per-agent key registry,
  3. hands every authenticated event to `on_event` (injected).

All policy (what happens to an event) lives in manager/pipeline.py and
is wired in run_manager.py, the composition root. This mirrors real
Wazuh: `remoted` ships events inward; `analysisd`/`engine` decide.
"""
import json
import os
import secrets
import socket
import threading

from .. import protocol


class RemotedServer:
    """Accepts agent connections, feeds events to an injected callback."""

    def __init__(self, host="127.0.0.1", port=1514, data_dir=None,
                 on_event=None, on_enroll=None, shared_config_file=None):
        if on_event is None:
            raise ValueError("RemotedServer needs an on_event callback — "
                             "wire one in the composition root "
                             "(see manager/pipeline.py)")
        self.host = host
        self.port = port
        self.on_event = on_event
        self.on_enroll = on_enroll or (lambda agent: None)
        self.shared_config_file = shared_config_file
        self.data_dir = data_dir or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self.keys_file = os.path.join(self.data_dir, "agent_keys.json")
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
        self.on_enroll(agent)   # let the composition root react
        protocol.send(conn,
                      (json.dumps({"type": "enroll_ok", "agent": agent,
                                   "key": new_key}) + "\n").encode("utf-8"),
                      key=protocol.KEY)
        print(f"[remoted] enrolled agent '{agent}' ({addr[0]}) — issued unique key")

    # ---------- centralized agent config (shared/agent.conf) ----------
    def _read_shared_config(self):
        """Load the centrally managed agent config, {} when absent."""
        if not self.shared_config_file or not os.path.exists(
                self.shared_config_file):
            return {}
        try:
            with open(self.shared_config_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError) as e:
            print(f"[remoted] shared config unreadable ({e}) — sending {{}}")
            return {}

    def _send_config(self, conn, key):
        """Reply to a get_config request (like remoted serving agent.conf)."""
        cfg = self._read_shared_config()
        protocol.send(conn,
                      (json.dumps({"type": "config", "agent": "",
                                   "data": json.dumps(cfg)}) + "\n")
                      .encode("utf-8"),
                      key=key)
        print(f"[remoted] served shared agent config "
              f"({len(cfg)} keys)")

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
                if msg.get("type") == "get_config":
                    self._send_config(conn, key)
                    continue
                # identity check: the key must belong to the claimed agent
                owner = self._key_owner.get(key)
                if owner and owner != msg.get("agent"):
                    print(f"[remoted] SECURITY: key belongs to '{owner}' but "
                          f"message claims agent '{msg.get('agent')}' — dropping")
                    break
                self.on_event(msg)
        except (socket.timeout, ConnectionError, ValueError,
                json.JSONDecodeError) as e:
            print(f"[remoted] connection {addr} ended: {e}")
        finally:
            conn.close()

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
