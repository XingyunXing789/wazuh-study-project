"""Detection engine: matches events against rules and raises alerts.

This simulates the real detection engine (v4: src/analysisd,
v5: src/engine/). Rules come from ruleset/rules.json, mirroring how the
real ruleset/ directory holds detection rules.

New in v2:
  - "frequency": {"count": N, "seconds": T} — a rule only fires after N
    matches within T seconds per agent (like real brute-force rules, e.g.
    Wazuh rule 5712 vs plain 5710).
  - "response": active-response hook name, passed through in the alert so
    the manager can trigger it (see manager/active_response.py).
"""
import collections
import json
import os
import re
import time

RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ruleset", "rules.json")


class RuleEngine:
    def __init__(self, rules_file=RULES_FILE):
        self.rules_file = rules_file
        self.rules = []
        self._counters = {}     # {(rule_id, agent): deque[timestamps]}
        self.load_rules()

    def load_rules(self):
        """(Re)load rules from disk, sorted by id. Resets frequency counters."""
        with open(self.rules_file, "r", encoding="utf-8") as f:
            self.rules = sorted(json.load(f), key=lambda r: r["id"])
        self._counters = {}

    def _frequency_reached(self, rule, agent, freq):
        """True when this rule matched `count` times within `seconds`.

        Cross-agent correlation: rules with "correlate": "all_agents" share
        ONE counter across every agent (key ("*")) — so 3 failures on two
        different agents count together, like a distributed attack.
        """
        if rule.get("correlate") == "all_agents":
            agent = "*"
        key = (rule["id"], agent)
        now = time.time()
        window = self._counters.setdefault(key, collections.deque())
        window.append(now)
        while window and window[0] < now - freq["seconds"]:
            window.popleft()
        return len(window) >= freq["count"]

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
            if not re.search(rule["pattern"], str(event["data"])):
                continue
            freq = rule.get("frequency")
            if freq and not self._frequency_reached(rule, event["agent"], freq):
                continue

            alert_rule = {
                "id": rule["id"], "level": rule["level"],
                "name": rule["name"], "description": rule["description"],
            }
            if "response" in rule:
                alert_rule["response"] = rule["response"]
            if "mitre" in rule:
                alert_rule["mitre"] = rule["mitre"]
            alerts.append({
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "rule": alert_rule,
                "agent": event["agent"],
                "event_type": event["type"],
                "data": str(event["data"]),
            })
        return alerts
