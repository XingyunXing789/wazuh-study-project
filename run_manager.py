"""Entry point for the manager side.

Run:  python run_manager.py
Starts the three manager pieces, mirroring real Wazuh daemons:
  - remoted  (TCP 1514, receives agent events)   -> src/remoted/
  - engine   (rule matching)                     -> src/engine/ (v5) / analysisd (v4)
  - api      (REST on 55000)                     -> api/ + framework/
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mini_wazuh.manager.engine import RuleEngine
from mini_wazuh.manager.remoted import RemotedServer
from mini_wazuh.manager.store import Store
from mini_wazuh.api.server import start_api


def main():
    store = Store()
    engine = RuleEngine()
    remoted = RemotedServer(store=store, engine=engine)

    print("=" * 60)
    print("Mini-Wazuh Manager  (press Ctrl+C to stop)")
    print("=" * 60)
    remoted.start()
    start_api(store=store, engine=engine)
    print(f"[engine] {len(engine.rules)} rules loaded from ruleset/rules.json")
    print(f"[store ] data directory: {store.data_dir}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[manager] stopped")


if __name__ == "__main__":
    main()
