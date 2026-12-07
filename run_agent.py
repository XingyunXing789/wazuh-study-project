"""Entry point for the agent side.

Run (in a second terminal):  python run_agent.py
The agent watches mini_wazuh/watched/ for file changes and tails
mini_wazuh/watched/sample.log for log events, sending everything to
the manager on port 1514.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mini_wazuh.agent.client_agent import MiniAgent

BASE = os.path.dirname(os.path.abspath(__file__))
WATCH_DIR = os.path.join(BASE, "mini_wazuh", "watched")
LOG_PATH = os.path.join(WATCH_DIR, "sample.log")


def main():
    print("=" * 60)
    print("Mini-Wazuh Agent  (press Ctrl+C to stop)")
    print("=" * 60)
    print(f"Try it: edit a file in {WATCH_DIR}")
    print(f"        or append 'Failed password for root' to sample.log\n")
    agent = MiniAgent(name="mini-agent-1", watch_dir=WATCH_DIR, log_path=LOG_PATH)
    agent.start(interval=5.0)


if __name__ == "__main__":
    main()
