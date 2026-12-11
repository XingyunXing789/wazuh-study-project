"""Client-agent: the endpoint daemon that runs on every monitored host.

Real code: src/client-agent/ + src/addagent/ — the agent enrolls with the
manager (receiving a unique key), then connects and streams events from
its local modules over the encrypted protocol.

Flow:
  1. Fresh agent (no key file) -> sends "enroll" with the bootstrap key,
     receives its unique key, stores it locally.
  2. After enrolling it requests the centrally managed agent config
     (like real Wazuh's shared agent.conf served by remoted) and applies
     behavioral settings: polling interval, ignore patterns.
  3. Every later run loads the stored key and authenticates silently.
  4. If the manager was reset (key unknown), the agent clears its key and
     re-enrolls automatically.
"""
import json
import os
import socket
import time

from .. import protocol
from .logcollector import LogCollector
from .syscheck import SyscheckScanner


def collect_packages():
    """Installed Python packages on this host: {name: version}.

    Real Wazuh collects full OS package inventories; we scope it to the
    Python environment — enough to demo vulnerability matching.
    """
    from importlib import metadata
    packages = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"]
        version = dist.metadata["Version"]
        if name and version:
            packages[name] = version
    return packages


class MiniAgent:
    INVENTORY_EVERY = 12      # send inventory every N cycles (~1 min at 5 s)

    def __init__(self, name, manager_host="127.0.0.1", manager_port=1514,
                 watch_dirs=None, log_files=None, ignore_patterns=None,
                 os_info="", key_file=None):
        self.name = name
        self.manager_host = manager_host
        self.manager_port = manager_port
        self.os_info = os_info
        self.syscheck = SyscheckScanner(watch_dirs, ignore_patterns)
        self.logcollector = LogCollector(log_files)
        self._sock = None
        self._cycles = 0
        self.key_file = key_file
        self.key = protocol.KEY      # bootstrap until enrolled
        self._pushed_interval = None  # set by the manager's shared config
        self._load_key()

    # ---------- enrollment (os_auth lite) ----------
    def _load_key(self):
        if self.key_file and os.path.exists(self.key_file):
            try:
                with open(self.key_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if data.get("agent") == self.name and data.get("key"):
                    self.key = data["key"]
                    print("[agent] loaded existing enrollment key")
            except (OSError, json.JSONDecodeError):
                pass  # corrupted key file -> just re-enroll

    def _save_key(self):
        if self.key_file:
            os.makedirs(os.path.dirname(self.key_file), exist_ok=True)
            with open(self.key_file, "w", encoding="utf-8") as f:
                json.dump({"agent": self.name, "key": self.key}, f, indent=2)

    def enroll(self):
        """Ask the manager for a unique key (first contact, bootstrap key)."""
        self._send_raw({"type": "enroll", "agent": self.name, "data": ""},
                       key=protocol.KEY)
        reply = json.loads(protocol.recv(self._sock, key=protocol.KEY)
                           .decode("utf-8"))
        if reply.get("type") != "enroll_ok" or not reply.get("key"):
            raise ValueError("protocol: invalid enrollment reply")
        self.key = reply["key"]
        self._save_key()
        print("[agent] enrolled — unique key received and stored")

    def _clear_key(self):
        if self.key_file and os.path.exists(self.key_file):
            try:
                os.remove(self.key_file)
            except OSError:
                pass
        self.key = protocol.KEY
        print("[agent] local key cleared — will re-enroll")

    # ---------- centralized config (shared agent.conf) ----------
    def apply_pushed_config(self, cfg):
        """Apply manager-pushed behavioral settings (never paths/identity).

        Real Wazuh keeps connection settings in the local ossec.conf and
        pushes behavior via a shared agent.conf — we follow the same
        split: only interval and ignore patterns can be pushed.
        """
        if not isinstance(cfg, dict):
            print("[agent] pushed config is not an object — ignored")
            return
        unknown = set(cfg) - {"interval", "ignore_patterns"}
        if unknown:
            print("[agent] pushed config has unsupported keys: "
                  + ", ".join(sorted(unknown)))
        interval = cfg.get("interval")
        if isinstance(interval, (int, float)) and interval > 0:
            self._pushed_interval = float(interval)
            print(f"[agent] manager config applied: interval={interval}s")
        patterns = cfg.get("ignore_patterns")
        if isinstance(patterns, list) and all(
                isinstance(p, str) for p in patterns):
            self.syscheck.ignore_patterns = patterns
            print(f"[agent] manager config applied: "
                  f"ignore={', '.join(patterns) or 'none'}")

    def request_config(self):
        """Ask the manager for the shared agent config (after enrollment)."""
        self._send_raw({"type": "get_config", "agent": self.name, "data": ""})
        reply = json.loads(protocol.recv(self._sock, key=self.key)
                           .decode("utf-8"))
        if reply.get("type") != "config":
            print("[agent] unexpected config reply — skipped")
            return
        cfg = json.loads(reply.get("data") or "{}")
        self.apply_pushed_config(cfg)

    # ---------- transport ----------
    def _connect(self):
        """Connect (and reconnect) to the manager."""
        self._sock = socket.create_connection(
            (self.manager_host, self.manager_port), timeout=10)
        print(f"[agent] connected to manager "
              f"{self.manager_host}:{self.manager_port}")

    def _send_raw(self, event, key=None):
        protocol.send(self._sock,
                      (json.dumps(event, ensure_ascii=False) + "\n")
                      .encode("utf-8"),
                      key=key or self.key)

    def _send_safe(self, event):
        try:
            if self._sock is None:
                self._connect()
            self._send_raw(event)
        except OSError:
            print("[agent] connection lost, retrying next cycle")
            self._sock = None

    # ---------- main loop ----------
    def start(self, interval=5.0):
        """Main agent loop: enroll -> heartbeat + FIM + logs + inventory."""
        print(f"[agent] starting as '{self.name}' "
              f"(watching: {', '.join(self.syscheck.watch_dirs)})")
        while True:
            self._cycles += 1
            try:
                if self._sock is None:
                    self._connect()
                if self.key == protocol.KEY:
                    self.enroll()          # fresh agent: get a unique key
                    self.request_config()  # then fetch the shared config

                self._send_raw({"type": "heartbeat", "agent": self.name,
                                "data": ""})
                for ev in self.syscheck.scan():
                    self._send_raw({"type": "integrity", "agent": self.name,
                                    "data": json.dumps(ev, ensure_ascii=False)})
                for path, line in self.logcollector.collect_new_lines():
                    self._send_raw({"type": "log", "agent": self.name,
                                    "data": f"{path}: {line}"})
                if self._cycles % self.INVENTORY_EVERY == 0:
                    print("[agent] sending software inventory...")
                    self._send_raw({
                        "type": "inventory", "agent": self.name,
                        "data": json.dumps({"packages": collect_packages()}),
                    })
            except (OSError, ValueError) as e:
                print(f"[agent] connection problem ({e}) — will retry")
                self._sock = None
                if self.key != protocol.KEY:
                    # manager probably restarted with a fresh data dir
                    self._clear_key()
            time.sleep(self._pushed_interval or interval)


def run_agent_in_thread(agent):
    import threading
    threading.Thread(target=agent.start, daemon=True).start()
