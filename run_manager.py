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
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mini_wazuh import protocol
from mini_wazuh.api.server import start_api
from mini_wazuh.config import DEFAULT_MANAGER, load_config, resolve_paths
from mini_wazuh.manager.engine import RuleEngine
from mini_wazuh.manager.pipeline import EventPipeline
from mini_wazuh.manager.queue import EventQueue
from mini_wazuh.manager.remoted import RemotedServer
from mini_wazuh.manager.store import Store

BASE = os.path.dirname(os.path.abspath(__file__))
CONF_FILE = os.path.join(BASE, "mini_wazuh", "manager.conf.json")


def _watch_rules(engine, interval=2.0):
    """Auto-reload rules.json when it changes (like a SIGHUP ruleset reload)."""
    try:
        last = engine.rules_mtime()
    except OSError:
        return
    while True:
        time.sleep(interval)
        try:
            current = engine.rules_mtime()
        except OSError:
            continue
        if current != last:
            engine.load_rules()
            last = current
            print(f"[engine] rules.json changed -> reloaded "
                  f"{len(engine.rules)} rules")


def main():
    cfg = resolve_paths(load_config(CONF_FILE, DEFAULT_MANAGER, "manager"),
                        BASE, ("data_dir",))

    store = Store(data_dir=cfg["data_dir"], dedup_window=cfg["dedup_window"])
    engine = RuleEngine(disabled=cfg["disabled_rules"])

    # Composition root: transport (remoted) knows nothing about policy;
    # the pipeline owns every decision. The queue decouples receivers
    # from processing so bursts of agents cannot stall them.
    pipeline = EventPipeline(store=store, engine=engine)
    event_queue = EventQueue(on_event=pipeline.handle_event,
                             maxsize=cfg.get("event_queue_size", 1000))
    remoted = RemotedServer(host=cfg["host"], port=cfg["remote_port"],
                            data_dir=cfg["data_dir"],
                            on_event=event_queue.submit,
                            on_enroll=store.register_agent,
                            shared_config_file=os.path.join(
                                BASE, "mini_wazuh", "shared",
                                "agent.conf.json"))

    print("=" * 62)
    print("Mini-Wazuh Manager v3  (press Ctrl+C to stop)")
    print(f"config: {CONF_FILE}")
    print("=" * 62)
    remoted.start()
    start_api(host=cfg["host"], port=cfg["api_port"], store=store, engine=engine)
    print(f"[engine] {len(engine.rules)} rules loaded from ruleset/rules.json"
          + (f" ({len(engine.disabled)} disabled)" if engine.disabled else ""))
    print(f"[proto ] transport: {protocol.describe()}")
    if cfg["auto_reload"]:
        threading.Thread(target=_watch_rules, args=(engine,), daemon=True).start()
        print("[engine] auto-reload enabled (rules.json polled every 2s)")
    print(f"[vulndb] {len(pipeline.vuln.feed)} CVE feed entries loaded")
    print(f"[queue ] event queue: capacity {event_queue.stats()['capacity']}"
          f" (drop-oldest on overflow)")
    print(f"[store ] SQLite database: {store.db_path}")
    print(f"[store ] alert dedup window: "
          f"{cfg['dedup_window']}s" if cfg["dedup_window"] else
          "[store ] alert deduplication: off")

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
