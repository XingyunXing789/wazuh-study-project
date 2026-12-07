"""Entry point for the agent side.

Run (in a second terminal):  python run_agent.py
All settings come from mini_wazuh/agent.conf.json — edit that file to
change the agent name, watch folders, log files or the manager address.
"""
import os
import platform
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mini_wazuh.agent.client_agent import MiniAgent
from mini_wazuh.config import DEFAULT_AGENT, load_config, resolve_paths

BASE = os.path.dirname(os.path.abspath(__file__))
CONF_FILE = os.path.join(BASE, "mini_wazuh", "agent.conf.json")


def main():
    cfg = resolve_paths(load_config(CONF_FILE, DEFAULT_AGENT, "agent"), BASE,
                        ("watch_dirs", "log_files", "key_file"))

    print("=" * 62)
    print("Mini-Wazuh Agent v3  (press Ctrl+C to stop)")
    print(f"config: {CONF_FILE}")
    print("=" * 62)
    print(f"Try it: edit a file in {cfg['watch_dirs'][0]}")
    print("        or append 'Failed password for root from 10.0.0.8' to sample.log")
    print("        (3 failures within 60s -> brute-force alert + IP blocked)")
    print()

    agent = MiniAgent(
        name=cfg["name"],
        manager_host=cfg["manager_host"],
        manager_port=cfg["manager_port"],
        watch_dirs=cfg["watch_dirs"],
        log_files=cfg["log_files"],
        ignore_patterns=cfg["ignore_patterns"],
        os_info=f"{platform.system()} {platform.release()} "
                f"(Python {platform.python_version()})",
        key_file=cfg["key_file"],
    )
    agent.start(interval=float(cfg["interval"]))


if __name__ == "__main__":
    main()
