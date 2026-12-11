"""Event pipeline: the manager's policy, in one place.

Real code: analysisd/engine decide, wazuh-db stores, os_execd responds.
This module OWNS the decisions:
  - which event types exist and what each one means,
  - every event counts as a heartbeat,
  - inventories go to the vulnerability detector,
  - logs and integrity events go to the rule engine,
  - every alert is stored, logged and (if configured) actively answered.

It does NOT know about sockets or keys — that is remoted.py's job.
run_manager.py (the composition root) connects the two.
"""
import json

from .active_response import ActiveResponse
from .engine import RuleEngine
from .store import Store
from .vuln import FEED_FILE, VulnDetector


class EventPipeline:
    """Receives authenticated events and decides what happens to them."""

    def __init__(self, data_dir=None, store=None, engine=None, vuln=None,
                 ar=None):
        self.store = store or Store(data_dir=data_dir)
        self.engine = engine or RuleEngine()
        self.vuln = vuln or VulnDetector(FEED_FILE)
        self.ar = ar or ActiveResponse(self.store.data_dir)

    def fire(self, alert):
        """Store, log and (if configured) actively respond to one alert."""
        result = self.store.save_alert(alert)
        suffix = (f" [duplicate x{result['count']}]"
                  if result.get("deduplicated") else "")
        print(f"[pipeline] ALERT level {alert['rule']['level']}: "
              f"{alert['rule']['name']} (agent={alert['agent']}){suffix}")
        self.ar.execute(alert)

    def handle_event(self, event):
        """One decision point for every authenticated event."""
        agent = event.get("agent", "unknown")
        etype = event.get("type", "log")

        # Every event acts as a heartbeat and auto-enrolls new agents.
        self.store.register_agent(agent)

        if etype == "heartbeat":
            return  # nothing else to do

        if etype == "inventory":
            packages = json.loads(event["data"])["packages"]
            for alert in self.vuln.check(agent, packages):
                self.fire(alert)
            return

        # log / integrity events go through the rule engine; the engine
        # decodes the event in place, so decoded fields ride along on alerts
        for alert in self.engine.analyze(event):
            alert["decoded"] = event.get("decoded")
            self.fire(alert)
