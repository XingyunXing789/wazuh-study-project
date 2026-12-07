"""Detection engine: matches events against rules and raises alerts.

This simulates the real detection engine (v4: src/analysisd,
v5: src/engine/). Rules come from ruleset/rules.json, mirroring how the
real ruleset/ directory holds detection rules.
"""
import json
import os
import re
import time

RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ruleset", "rules.json")


class RuleEngine:
    def __init__(self, rules_file=RULES_FILE):
        self.rules_file = rules_file
        self.rules = []
        self.load_rules()

    def load_rules(self):
        """(Re)load rules from disk, sorted by id."""
        with open(self.rules_file, "r", encoding="utf-8") as f:
            self.rules = sorted(json.load(f), key=lambda r: r["id"])

    def analyze(self, event):
        """Check one event against every rule.

        An event looks like:
          {"type": "log" | "integrity", "agent": "name", "data": "..."}
        Returns a list of alert dicts (usually 0 or 1 alert).
        """
        alerts = []
        for rule in self.rules:
            if rule.get("applies_to") != event["type"]:
                continue
            if re.search(rule["pattern"], str(event["data"])):
                alerts.append({
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "rule": {"id": rule["id"], "level": rule["level"],
                             "name": rule["name"], "description": rule["description"]},
                    "agent": event["agent"],
                    "event_type": event["type"],
                    "data": str(event["data"]),
                })
        return alerts
