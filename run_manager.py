"""Entry point for the manager side.

Run:  python run_manager.py
All settings come from mini_wazuh/manager.conf.json (see mini_wazuh/config.py).
Starts the manager pieces, mirroring real Wazuh daemons:
  - remoted (TCP 1514, encrypted agent events)     -> src/remoted/
  - engine  (rule matching, frequency, responses)  -> src/engine/ (v5)
  - wazuh-db simulation (SQLite agent registry)    -> src/wazuh_db/
  - vulnerability detector + active response       -> src/wazuh_modules/, src/os_execd/
  - api + web dashboard (port 55000)               -> api/ + framework/
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mini_wazuh.api.server import start_api
from mini_wazuh.config import DEFAULT_MANAGER, load_config, resolve_paths
from mini_wazuh.manager.active_response import ActiveResponse
from mini_wazuh.manager.engine import RuleEngine
from mini_wazuh.manager.remoted import RemotedServer
from mini_wazuh.manager.store import Store

BASE = os.path.dirname(os.path.abspath(__file__))
CONF_FILE = os.path.join(BASE, "mini_wazuh", "manager.conf.json")


def main():
    cfg = resolve_paths(load_config(CONF_FILE, DEFAULT_MANAGER, "manager"),
                        BASE, ("data_dir",))

    store = Store(data_dir=cfg["data_dir"])
    engine = RuleEngine(disabled=cfg["disabled_rules"])
    ar = ActiveResponse(store.data_dir)
    remoted = RemotedServer(host=cfg["host"], port=cfg["remote_port"],
                            store=store, engine=engine, ar=ar)

    print("=" * 62)
    print("Mini-Wazuh Manager v3  (press Ctrl+C to stop)")
    print(f"config: {CONF_FILE}")
    print("=" * 62)
    remoted.start()
    start_api(host=cfg["host"], port=cfg["api_port"], store=store, engine=engine)
    print(f"[engine] {len(engine.rules)} rules loaded from ruleset/rules.json"
          + (f" ({len(engine.disabled)} disabled)" if engine.disabled else ""))
    print(f"[vulndb] {len(remoted.vuln.feed)} CVE feed entries loaded")
    print(f"[store ] SQLite database: {store.db_path}")

    if cfg["retention_days"] > 0:
        removed = store.purge_alerts(cfg["retention_days"])
        print(f"[store ] retention {cfg['retention_days']}d -> "
              f"purged {removed} old alerts")

    print(f"[dashboard] open http://{cfg['host']}:{cfg['api_port']}/  "
          f"in your browser")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[manager] stopped")


if __name__ == "__main__":
    main()
