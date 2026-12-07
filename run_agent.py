"""Entry point for the agent side.

Run (in a second terminal):  python run_agent.py
The agent watches mini_wazuh/watched/ for file changes, tails the log
files in that directory, sends heartbeats and (every minute) its Python
package inventory — all through the encrypted protocol.
"""
import os
import platform
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mini_wazuh.agent.client_agent import MiniAgent

BASE = os.path.dirname(os.path.abspath(__file__))
WATCH_DIR = os.path.join(BASE, "mini_wazuh", "watched")
LOG_FILE = os.path.join(WATCH_DIR, "sample.log")


def main():
    print("=" * 62)
    print("Mini-Wazuh Agent v2  (press Ctrl+C to stop)")
    print("=" * 62)
    print(f"Try it: edit a file in {WATCH_DIR}")
    print("        or append 'Failed password for root from 10.0.0.8' to sample.log")
    print("        (3 failures within 60s -> brute-force alert + IP blocked)")
    print()
    agent = MiniAgent(
        name="mini-agent-1",
        watch_dirs=[WATCH_DIR],
        log_files=[LOG_FILE],
        ignore_patterns=["*.tmp"],
        os_info=f"{platform.system()} {platform.release()} (Python {platform.python_version()})",
        key_file=os.path.join(BASE, "mini_wazuh", "data",
                              "agent_mini-agent-1_key.json"),
    )
    agent.start(interval=5.0)


if __name__ == "__main__":
    main()
