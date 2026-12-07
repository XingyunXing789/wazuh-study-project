"""mw.py — command-line client for your Mini-Wazuh manager.

Real equivalent: manage_agents / wazuh-control CLI tools.

Usage:
  python mw.py status            agents + alert counters
  python mw.py alerts [N]        show the latest N alerts (--offset O pages back)
  python mw.py alerts -q "text"  search alerts by rule, agent or data
  python mw.py ack ID [ID ...]   mark alerts as acknowledged
  python mw.py agents            list registered agents
  python mw.py rules             list loaded detection rules
  python mw.py reload            reload the ruleset on the manager
  python mw.py purge [days]      delete alerts older than N days (default 30)
  python mw.py test "text"       dry-run a log line against the ruleset
  python mw.py export [file.csv] export alerts to CSV (default alerts_export.csv)
  python mw.py blocklist         show IPs blocked by active response
"""
import argparse
import json
import os
import sys
import urllib.parse
import urllib.request

API = "http://127.0.0.1:55000"
TOKEN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "mini_wazuh", "data", "api_token.txt")
BLOCKLIST = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "mini_wazuh", "data", "blocklist.txt")


def _auth_headers():
    """The manager generates data/api_token.txt on first start."""
    if os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            token = f.read().strip()
        if token:
            return {"Authorization": f"Bearer {token}"}
    return {}


def get(path):
    req = urllib.request.Request(API + path, headers=_auth_headers())
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def post(path, payload):
    req = urllib.request.Request(
        API + path, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={**_auth_headers(), "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def cmd_status(_):
    stats = get("/stats")
    print(f"agents    : {stats['active_agents']} active / {stats['total_agents']} total")
    print(f"alerts    : {stats['total_alerts']} total "
          f"(high severity >=10: {stats['high_severity']})")
    for level, count in sorted(stats["alerts_by_level"].items(),
                               key=lambda kv: -int(kv[0])):
        print(f"  level {level:>2}: {count} alerts")


def cmd_alerts(args):
    query = (f"&q={urllib.parse.quote(args.query)}" if args.query else "")
    alerts = get(f"/alerts?limit={args.n}&offset={args.offset}{query}")["data"]
    for a in alerts:
        dup = f" x{a['count']}" if a.get("count", 1) > 1 else ""
        ack = " [ack]" if a.get("ack") else ""
        print(f"{a['timestamp']}  L{a['rule']['level']:<2} "
              f"[{a['rule']['id']}] {a['rule']['name']:<22} "
              f"({a['agent']}){dup}{ack} {str(a['data'])[:70]}")
    if not alerts:
        print("no alerts yet — trigger one: "
              "echo 'Failed password' >> mini_wazuh/watched/sample.log")


def cmd_agents(_):
    for a in get("/agents")["data"]:
        print(f"[{a['id']:>3}] {a['name']:<18} {a['status']:<8} "
              f"{a['ip']:<12} {a['os']}  last seen: {a['last_seen'] or 'never'}")


def cmd_rules(_):
    for r in get("/rules")["data"]:
        suffix = ""
        extras = []
        if r.get("frequency"):
            extras.append(f"frequency {r['frequency']['count']}/{r['frequency']['seconds']}s")
        if r.get("response"):
            extras.append(f"response={r['response']}")
        if r.get("mitre"):
            extras.append(f"MITRE {r['mitre']['id']} {r['mitre']['name']}")
        if extras:
            suffix = f"  ({', '.join(extras)})"
        print(f"[{r['id']}] L{r['level']:<2} {r['name']:<26} {r['description']}{suffix}")


def cmd_reload(_):
    req = urllib.request.Request(API + "/rules/reload", data=b"{}",
                                 method="POST", headers=_auth_headers())
    with urllib.request.urlopen(req, timeout=10) as r:
        print(json.load(r)["data"])


def cmd_purge(args):
    """Retention: delete alerts older than N days on the manager."""
    req = urllib.request.Request(
        API + "/alerts/purge",
        data=json.dumps({"days": args.days}).encode("utf-8"),
        method="POST",
        headers={**_auth_headers(), "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        print(json.load(r)["data"])


def cmd_test(args):
    """Dry-run: which rules match this text? (frequency counters untouched)"""
    req = urllib.request.Request(
        API + "/rules/test",
        data=json.dumps({"text": " ".join(args.text)}).encode("utf-8"),
        method="POST",
        headers={**_auth_headers(), "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        results = json.load(r)["data"]
    if not results:
        print("no rule matched — try 'Failed password for root' or 'error: disk'")
        return
    for res in results:
        flag = "" if res["enabled"] else "  [DISABLED]"
        mitre = f"  MITRE {res['mitre']['id']}" if res.get("mitre") else ""
        print(f"[{res['id']}] L{res['level']:<2} {res['name']:<26} "
              f"{res['note']}{flag}{mitre}")


def cmd_export(args):
    """Download alerts as CSV for Excel/spreadsheet analysis."""
    target = args.file or "alerts_export.csv"
    req = urllib.request.Request(API + "/alerts/export",
                                 headers=_auth_headers())
    with urllib.request.urlopen(req, timeout=10) as r:
        data = r.read()
    with open(target, "wb") as f:
        f.write(data)
    rows = max(len(data.decode("utf-8").strip().splitlines()) - 1, 0)
    print(f"exported {rows} alerts -> {target}")


def cmd_ack(args):
    """Mark alerts as acknowledged (triage)."""
    print(post("/alerts/ack", {"ids": args.ids})["data"])


def cmd_blocklist(_):
    if os.path.exists(BLOCKLIST):
        with open(BLOCKLIST, "r", encoding="utf-8") as f:
            print(f.read().rstrip() or "(empty)")
    else:
        print("(empty — no active response has fired yet)")


def main():
    parser = argparse.ArgumentParser(description="Mini-Wazuh CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p_alerts = sub.add_parser("alerts")
    p_alerts.add_argument("n", nargs="?", type=int, default=10)
    p_alerts.add_argument("--offset", type=int, default=0)
    p_alerts.add_argument("--query", "-q", default=None,
                          help="search rule name, agent or data")
    sub.add_parser("agents")
    sub.add_parser("rules")
    sub.add_parser("reload")
    p_purge = sub.add_parser("purge")
    p_purge.add_argument("days", nargs="?", type=int, default=30)
    p_test = sub.add_parser("test")
    p_test.add_argument("text", nargs="+")
    p_export = sub.add_parser("export")
    p_export.add_argument("file", nargs="?", default=None)
    p_ack = sub.add_parser("ack")
    p_ack.add_argument("ids", nargs="+", type=int)
    sub.add_parser("blocklist")
    args = parser.parse_args()
    {"status": cmd_status, "alerts": cmd_alerts, "agents": cmd_agents,
     "rules": cmd_rules, "reload": cmd_reload, "purge": cmd_purge,
     "test": cmd_test, "export": cmd_export, "ack": cmd_ack,
     "blocklist": cmd_blocklist}[args.cmd](args)


if __name__ == "__main__":
    main()
