"""Simple JSON-file storage.

This simulates what the real Wazuh does with wazuh-db (agent registry)
and alerts.json (detection output). Real code: src/wazuh_db/, src/init/.
"""
import json
import os
import threading

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")


class Store:
    """Thread-safe JSON storage for agents and alerts."""

    def __init__(self, data_dir=DATA_DIR):
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(self.data_dir, exist_ok=True)
        self.agents_file = os.path.join(self.data_dir, "agents.json")
        self.alerts_file = os.path.join(self.data_dir, "alerts.json")
        self.lock = threading.Lock()

    def _load(self, path, default):
        if not os.path.exists(path):
            return default
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _save(self, path, data):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    # ---------- agents (like wazuh-db) ----------
    def register_agent(self, name, ip="127.0.0.1"):
        """Register an agent if it does not exist, return its record."""
        with self.lock:
            agents = self._load(self.agents_file, {})
            if name not in agents:
                agents[name] = {
                    "id": str(len(agents) + 1),
                    "name": name,
                    "ip": ip,
                    "status": "active",
                    "last_seen": "",
                }
                self._save(self.agents_file, agents)
            return agents[name]

    def list_agents(self):
        with self.lock:
            return list(self._load(self.agents_file, {}).values())

    # ---------- alerts (like alerts.json) ----------
    def save_alert(self, alert):
        with self.lock:
            alerts = self._load(self.alerts_file, [])
            alerts.append(alert)
            self._save(self.alerts_file, alerts)

    def list_alerts(self, limit=100):
        with self.lock:
            alerts = self._load(self.alerts_file, [])
            return alerts[-limit:]
