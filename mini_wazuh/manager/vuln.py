"""Vulnerability detection lite: match agent software inventory vs a CVE feed.

Real code: src/wazuh_modules/vulnerability_scanner/ — correlates the
agent's package inventory with continuously updated CVE databases.
We keep a tiny local feed (ruleset/vuln_feed.json) and compare versions.

Educational simplification: real CVE feeds are huge OVAL databases and
version comparison is far subtler than numeric tuples.
"""
import json
import os
import time

FEED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "..", "ruleset", "vuln_feed.json")


def version_tuple(version):
    """'1.26.5' -> (1, 26, 5); non-numeric suffixes are ignored."""
    parts = []
    for chunk in version.split("."):
        num = ""
        for ch in chunk:
            if ch.isdigit():
                num += ch
            else:
                break
        parts.append(int(num) if num else 0)
    return tuple(parts)


class VulnDetector:
    def __init__(self, feed_file):
        self.feed_file = feed_file
        self.feed = []
        self.load_feed()

    def load_feed(self):
        with open(self.feed_file, "r", encoding="utf-8") as f:
            self.feed = json.load(f)

    def check(self, agent, packages):
        """packages: {name: version} from an agent inventory event.

        Returns alert dicts for every vulnerable package found.
        """
        alerts = []
        for cve in self.feed:
            installed = {k.lower(): v for k, v in packages.items()}
            name = cve["package"].lower()
            if name not in installed:
                continue
            if version_tuple(installed[name]) < version_tuple(cve["vulnerable_below"]):
                alerts.append({
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "rule": {
                        "id": 109001,
                        "level": 7,
                        "name": "vulnerable_package",
                        "description": (
                            f"{cve['cve_id']}: {cve['package']} "
                            f"{installed[name]} < {cve['vulnerable_below']} "
                            f"— {cve['summary']}"
                        ),
                    },
                    "agent": agent,
                    "event_type": "inventory",
                    "data": f"{cve['package']}=={installed[name]}",
                })
        return alerts
