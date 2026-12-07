"""wazuh-db simulation: agent metadata database.

Real code: src/wazuh_db/ — a daemon holding per-agent state (last keep
alive, inventory sync status, etc.). Here the Store already keeps agents
in SQLite with heartbeat tracking; this module is the thin registry API.
"""
from .store import Store


class WazuhDB:
    def __init__(self, store=None):
        self.store = store or Store()

    def register(self, name, ip="127.0.0.1", os_info=""):
        return self.store.register_agent(name, ip, os_info)

    def agents(self):
        return self.store.list_agents()
