"""Client-agent: the endpoint daemon that runs on every monitored host.

Real code: src/client-agent/ — connects to the manager (port 1514),
runs local modules (logcollector, syscheckd, rootcheck...) and sends
their events. We combine our two mini modules into one loop.
"""
import json
import socket
import threading
import time

from .logcollector import LogCollector
from .syscheck import SyscheckScanner


class MiniAgent:
    def __init__(self, name, manager_host="127.0.0.1", manager_port=1514,
                 watch_dir=None, log_path=None):
        self.name = name
        self.manager_host = manager_host
        self.manager_port = manager_port
        self.syscheck = SyscheckScanner(watch_dir)
        self.logcollector = LogCollector(log_path)
        self._sock = None

    def _connect(self):
        """Connect (and reconnect) to the manager."""
        self._sock = socket.create_connection(
            (self.manager_host, self.manager_port), timeout=10)
        print(f"[agent] connected to manager {self.manager_host}:{self.manager_port}")

    def _send(self, event):
        """Send one JSON event as a single line."""
        data = (json.dumps(event, ensure_ascii=False) + "\n").encode("utf-8")
        self._sock.sendall(data)

    def _send_safe(self, event):
        try:
            if self._sock is None:
                self._connect()
            self._send(event)
        except OSError:
            print("[agent] connection lost, retrying next cycle")
            self._sock = None

    def start(self, interval=5.0):
        """Main agent loop: syscheck scan + log tail, every `interval` sec."""
        print(f"[agent] starting as '{self.name}' "
              f"(watching: {self.syscheck.watch_dir})")
        while True:
            # 1) File integrity events
            for ev in self.syscheck.scan():
                self._send_safe({"type": "integrity", "agent": self.name,
                                 "data": json.dumps(ev, ensure_ascii=False)})

            # 2) Log events
            for line in self.logcollector.collect_new_lines():
                self._send_safe({"type": "log", "agent": self.name, "data": line})

            time.sleep(interval)


def run_agent_in_thread(agent):
    threading.Thread(target=agent.start, daemon=True).start()
