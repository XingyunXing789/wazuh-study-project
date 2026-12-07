"""Active response: run countermeasures when serious rules fire.

Real code: src/os_execd/ — executes scripts (firewall-drop, host-deny...)
configured per rule. Our lite version supports one built-in response,
"block_ip": extract the source IP from the event text and add it to
data/blocklist.txt, the way firewall-drop would add it to iptables.
"""
import os
import re
import time


class ActiveResponse:
    def __init__(self, data_dir):
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(self.data_dir, exist_ok=True)
        self.blocklist = os.path.join(self.data_dir, "blocklist.txt")

    def execute(self, alert):
        """Run the response attached to a fired alert, if any."""
        response = alert["rule"].get("response")
        if not response:
            return None
        if response == "block_ip":
            m = re.search(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})", alert["data"], re.I)
            ip = m.group(1) if m else "unknown"
            entry = (f"{time.strftime('%Y-%m-%d %H:%M:%S')}  block {ip}"
                     f"  (rule {alert['rule']['id']}, agent {alert['agent']})")
            with open(self.blocklist, "a", encoding="utf-8") as f:
                f.write(entry + "\n")
            print(f"[execd] ACTIVE RESPONSE: {entry}")
            return entry
        print(f"[execd] unknown response '{response}' — nothing executed")
        return None
