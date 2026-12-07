"""Entry point for the manager side.

Run:  python run_manager.py
Starts the manager pieces, mirroring real Wazuh daemons:
  - remoted (TCP 1514, encrypted agent events)     -> src/remoted/
  - engine  (rule matching, frequency, responses)  -> src/engine/ (v5)
  - wazuh-db simulation (SQLite agent registry)    -> src/wazuh_db/
  - vulnerability detector + active response       -> src/wazuh_modules/vulnerability_scanner/, src/os_execd/
  - api + web dashboard (port 55000)               -> api/ + framework/
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mini_wazuh.manager.active_response import ActiveResponse
from mini_wazuh.manager.engine import RuleEngine
from mini_wazuh.manager.remoted import FEED_FILE, RemotedServer
from mini_wazuh.manager.store import Store
from mini_wazuh.api.server import start_api


def main():
    store = Store()
    engine = RuleEngine()
    ar = ActiveResponse(store.data_dir)
    remoted = RemotedServer(store=store, engine=engine, ar=ar)

    print("=" * 62)
    print("Mini-Wazuh Manager v2  (press Ctrl+C to stop)")
    print("=" * 62)
    remoted.start()
    start_api(store=store, engine=engine)
    print(f"[engine] {len(engine.rules)} rules loaded from ruleset/rules.json")
    print(f"[vulndb] {len(remoted.vuln.feed)} CVE feed entries loaded")
    print(f"[store ] SQLite database: {store.db_path}")
    print(f"[dashboard] open http://127.0.0.1:55000/  in your browser")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[manager] stopped")


if __name__ == "__main__":
    main()
