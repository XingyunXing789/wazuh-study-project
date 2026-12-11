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

New in v3:
  - per-rule enable/disable from manager.conf.json ("disabled_rules").
  - test(text): dry-run a log line against the ruleset without touching
    frequency counters — the "rule tester" exposed by POST /rules/test.
"""
import collections
import json
import os
import re
import threading
import time

RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ruleset", "rules.json")


from . import decoders


def _fields_match(rule, decoded):
    """A rule with "fields" only fires if every named decoded field matches.

    Field conditions are exact string matches on values produced by the
    decoder chain (e.g. {"program": "sshd"}). Rules without "fields"
    match any decoded event — the decode stage only enriches, never
    blocks, unless the rule asks for specific fields.
    """
    wanted = rule.get("fields")
    if not wanted:
        return True
    if not decoded:
        return False
    return all(decoded.get(k) == v for k, v in wanted.items())


class RuleEngine:
    def __init__(self, rules_file=RULES_FILE, disabled=None):
        self.rules_file = rules_file
        self.rules = []
        self.disabled = {int(r) for r in (disabled or [])}
        self._counters = {}     # {(rule_id, agent): deque[timestamps]}
        self._decay = {}        # {(rule_id, agent): deque[timestamps]}
        self._lock = threading.Lock()   # reload vs. analyze threads
        self.load_rules()

    def load_rules(self):
        """(Re)load rules from disk, sorted by id. Resets frequency counters.

        Safe to call while other threads analyze events: parsing happens
        outside the lock and the swap inside it is a single assignment.
        "enabled" is stamped from the disabled set so the API/dashboard
        can show which rules are turned off.
        """
        with open(self.rules_file, "r", encoding="utf-8") as f:
            rules = sorted(json.load(f), key=lambda r: r["id"])
        for rule in rules:
            rule["enabled"] = rule["id"] not in self.disabled
        with self._lock:
            self.rules = rules
            self._counters = {}
            self._decay = {}

    def rules_mtime(self):
        """Last modification time of rules.json — used by the auto-reloader."""
        return os.path.getmtime(self.rules_file)

    def set_disabled(self, rule_ids):
        """Change the disabled set at runtime (e.g. from a future endpoint)."""
        self.disabled = {int(r) for r in (rule_ids or [])}
        for rule in self.rules:
            rule["enabled"] = rule["id"] not in self.disabled

    def test(self, text, event_type="log"):
        """Dry-run: which rules match this text? Counters are NOT touched.

        Frequency rules are reported as "would fire after N matches in Ts"
        instead of firing, so testing never skews live detection state.
        """
        results = []
        fake_event = {"type": event_type, "agent": "tester", "data": text}
        decoders.decode_event(fake_event)
        decoded = fake_event.get("decoded")
        for rule in self.rules:
            if rule.get("applies_to") != event_type:
                continue
            if not re.search(rule["pattern"], text):
                continue
            if not _fields_match(rule, decoded):
                continue
            freq = rule.get("frequency")
            if not rule.get("enabled", True):
                note = "disabled"
            elif freq:
                note = (f"would fire after {freq['count']} matches "
                        f"in {freq['seconds']}s")
            else:
                note = "fires immediately"
            decay = rule.get("decay")
            if decay and rule.get("enabled", True):
                note += (f"; decays after {decay.get('after', 3)} repeats "
                         f"(floor L{decay.get('floor', 1)})")
            results.append({
                "id": rule["id"], "level": rule["level"],
                "name": rule["name"], "description": rule["description"],
                "enabled": rule.get("enabled", True),
                "mitre": rule.get("mitre"), "note": note,
            })
        return results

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

    def _effective_level(self, rule, agent):
        """Apply optional severity decay for repeated firings.

        rule["decay"] = {"after": N, "step": S, "floor": F, "seconds": T}
        The first N firings within T seconds keep the full level; each
        further firing lowers it by S, never below F. Rationale (real SIEM
        practice): a noisy recurring event should stop screaming at full
        severity, while staying visible.

        Returns (effective_level, decayed_now).
        """
        decay = rule.get("decay")
        if not decay:
            return rule["level"], False
        now = time.time()
        window = decay.get("seconds", 300)
        times = self._decay.setdefault((rule["id"], agent),
                                       collections.deque())
        while times and now - times[0] > window:
            times.popleft()
        times.append(now)
        excess = len(times) - decay.get("after", 3)
        if excess <= 0:
            return rule["level"], False
        step = decay.get("step", 1)
        floor = decay.get("floor", 1)
        return max(floor, rule["level"] - step * excess), True

    def analyze(self, event):
        """Check one event against every rule.

        An event looks like:
          {"type": "log" | "integrity", "agent": "name", "data": "..."}
        Returns a list of alert dicts (usually 0 or 1 alert).
        """
        alerts = []
        decoders.decode_event(event)   # decode-then-match, like analysisd
        decoded = event.get("decoded")
        for rule in self.rules:
            if not rule.get("enabled", True):
                continue
            if rule.get("applies_to") != event["type"]:
                continue
            if not re.search(rule["pattern"], str(event["data"])):
                continue
            if not _fields_match(rule, decoded):
                continue
            freq = rule.get("frequency")
            if freq and not self._frequency_reached(rule, event["agent"], freq):
                continue

            level, decayed = self._effective_level(rule, event["agent"])
            alert_rule = {
                "id": rule["id"], "level": level,
                "name": rule["name"], "description": rule["description"],
            }
            if decayed:
                alert_rule["original_level"] = rule["level"]
                alert_rule["decayed"] = True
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
