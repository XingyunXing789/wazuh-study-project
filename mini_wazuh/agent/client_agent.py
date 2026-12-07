"""Client-agent: the endpoint daemon that runs on every monitored host.

Real code: src/client-agent/ — connects to the manager (port 1514),
runs local modules (logcollector, syscheckd, rootcheck...) and sends
their events over the encrypted protocol.

New in v2:
  - heartbeat every cycle -> manager tracks online/offline status
  - software inventory sent every 12th cycle -> vulnerability detection
  - all traffic goes through mini_wazuh/protocol.py
"""
import json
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
                 os_info=""):
        self.name = name
        self.manager_host = manager_host
        self.manager_port = manager_port
        self.os_info = os_info
        self.syscheck = SyscheckScanner(watch_dirs, ignore_patterns)
        self.logcollector = LogCollector(log_files)
        self._sock = None
        self._cycles = 0

    def _connect(self):
        """Connect (and reconnect) to the manager."""
        self._sock = socket.create_connection(
            (self.manager_host, self.manager_port), timeout=10)
        print(f"[agent] connected to manager "
              f"{self.manager_host}:{self.manager_port}")

    def _send_safe(self, event):
        try:
            if self._sock is None:
                self._connect()
            protocol.send(self._sock,
                          (json.dumps(event, ensure_ascii=False) + "\n")
                          .encode("utf-8"))
        except OSError:
            print("[agent] connection lost, retrying next cycle")
            self._sock = None

    def start(self, interval=5.0):
        """Main agent loop: heartbeat + FIM + logs (+ periodic inventory)."""
        print(f"[agent] starting as '{self.name}' "
              f"(watching: {', '.join(self.syscheck.watch_dirs)})")
        while True:
            self._cycles += 1
            self._send_safe({"type": "heartbeat", "agent": self.name, "data": ""})

            for ev in self.syscheck.scan():
                self._send_safe({"type": "integrity", "agent": self.name,
                                 "data": json.dumps(ev, ensure_ascii=False)})

            for path, line in self.logcollector.collect_new_lines():
                self._send_safe({"type": "log", "agent": self.name,
                                 "data": f"{path}: {line}"})

            if self._cycles % self.INVENTORY_EVERY == 0:
                print("[agent] sending software inventory...")
                self._send_safe({
                    "type": "inventory", "agent": self.name,
                    "data": json.dumps({"packages": collect_packages()}),
                })

            time.sleep(interval)


def run_agent_in_thread(agent):
    import threading
    threading.Thread(target=agent.start, daemon=True).start()
