"""SQLite storage: agent registry + alerts.

Real Wazuh also uses SQLite inside wazuh-db for per-agent state, and the
manager writes alerts out to alerts.json / forwards them to the indexer.
Replaced the earlier JSON-file version with SQLite so we learn how a real
multi-threaded server stores state safely (one connection per operation +
a lock, which is the simplest correct pattern).
"""
import json
import os
import sqlite3
import threading
import time

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
ONLINE_WINDOW = 30  # seconds: agent counts as "active" if seen within this


class Store:
    def __init__(self, data_dir=DATA_DIR, dedup_window=60):
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "mini_wazuh.db")
        self.lock = threading.Lock()
        self.dedup_window = max(0, int(dedup_window))
        self._init_db()

    def _connect(self):
        return sqlite3.connect(self.db_path)

    def _init_db(self):
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS agents (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    name      TEXT UNIQUE NOT NULL,
                    ip        TEXT DEFAULT '127.0.0.1',
                    os_info   TEXT DEFAULT '',
                    last_seen REAL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp   TEXT NOT NULL,
                    rule_id     INTEGER,
                    rule_level  INTEGER,
                    rule_name   TEXT,
                    description TEXT,
                    agent       TEXT,
                    event_type  TEXT,
                    data        TEXT,
                    count       INTEGER DEFAULT 1,
                    last_seen   TEXT,
                    ack         INTEGER DEFAULT 0,
                    original_level INTEGER,
                    decayed     INTEGER DEFAULT 0,
                    decoded     TEXT
                );
            """)
            # Migration for databases created before deduplication existed.
            cols = {row[1] for row in db.execute("PRAGMA table_info(alerts)")}
            if "count" not in cols:
                db.execute("ALTER TABLE alerts ADD COLUMN count INTEGER DEFAULT 1")
            if "last_seen" not in cols:
                db.execute("ALTER TABLE alerts ADD COLUMN last_seen TEXT")
                db.execute("UPDATE alerts SET last_seen = timestamp"
                           " WHERE last_seen IS NULL")
            if "ack" not in cols:
                db.execute("ALTER TABLE alerts ADD COLUMN ack INTEGER DEFAULT 0")
            if "original_level" not in cols:
                db.execute("ALTER TABLE alerts ADD COLUMN original_level INTEGER")
            if "decayed" not in cols:
                db.execute("ALTER TABLE alerts ADD COLUMN decayed INTEGER DEFAULT 0")
            if "decoded" not in cols:
                db.execute("ALTER TABLE alerts ADD COLUMN decoded TEXT")

    # ---------- agents (like wazuh-db) ----------
    @staticmethod
    def _agent_dict(row):
        aid, name, ip, os_info, last_seen = row
        status = "active" if time.time() - last_seen <= ONLINE_WINDOW else "offline"
        return {
            "id": aid,
            "name": name,
            "ip": ip,
            "os": os_info,
            "status": status,
            "last_seen": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_seen))
                         if last_seen else "",
        }

    def register_agent(self, name, ip="127.0.0.1", os_info=""):
        """Insert the agent if new (auto-enrollment) and refresh last_seen."""
        with self.lock, self._connect() as db:
            db.execute("INSERT OR IGNORE INTO agents(name, ip, os_info) VALUES(?,?,?)",
                       (name, ip, os_info))
            db.execute("UPDATE agents SET last_seen=? WHERE name=?",
                       (time.time(), name))
            row = db.execute(
                "SELECT id, name, ip, os_info, last_seen FROM agents WHERE name=?",
                (name,)).fetchone()
        return self._agent_dict(row)

    def touch_agent(self, name):
        """Heartbeat: only refresh last_seen. Returns False if unknown agent."""
        with self.lock, self._connect() as db:
            cur = db.execute("UPDATE agents SET last_seen=? WHERE name=?",
                             (time.time(), name))
            return cur.rowcount > 0

    def list_agents(self):
        with self.lock, self._connect() as db:
            rows = db.execute(
                "SELECT id, name, ip, os_info, last_seen FROM agents ORDER BY id"
            ).fetchall()
        return [self._agent_dict(r) for r in rows]

    # ---------- alerts (like alerts.json / the indexer) ----------
    def save_alert(self, alert):
        """Persist one alert, collapsing identical repeats within a window.

        Real Wazuh emits one alert per event and the dashboard/indexer groups
        them. We keep that grouping directly in SQLite: the same
        (rule, agent, event_type, data) seen again within `dedup_window`
        seconds increments `count` and refreshes `last_seen` instead of
        inserting a new row. dedup_window=0 disables deduplication.

        Returns {"deduplicated": bool, "count": int}.
        """
        ts = alert["timestamp"]
        rule = alert["rule"]
        with self.lock, self._connect() as db:
            if self.dedup_window > 0:
                cutoff = time.strftime(
                    "%Y-%m-%d %H:%M:%S",
                    time.localtime(time.time() - self.dedup_window))
                row = db.execute(
                    "SELECT id, count FROM alerts WHERE rule_id=? AND agent=?"
                    " AND event_type=? AND data=? AND last_seen >= ?"
                    " ORDER BY id DESC LIMIT 1",
                    (rule["id"], alert["agent"], alert["event_type"],
                     alert["data"], cutoff)).fetchone()
                if row:
                    db.execute("UPDATE alerts SET count=count+1, last_seen=?"
                               " WHERE id=?", (ts, row[0]))
                    return {"deduplicated": True, "count": row[1] + 1}
            db.execute(
                "INSERT INTO alerts(timestamp, rule_id, rule_level, rule_name,"
                " description, agent, event_type, data, count, last_seen,"
                " original_level, decayed, decoded)"
                " VALUES(?,?,?,?,?,?,?,?,1,?,?,?,?)",
                (ts, rule["id"], rule["level"], rule["name"],
                 rule["description"], alert["agent"], alert["event_type"],
                 alert["data"], ts,
                 rule.get("original_level", rule["level"]),
                 1 if rule.get("decayed") else 0,
                 json.dumps(alert["decoded"]) if alert.get("decoded") else None))
        return {"deduplicated": False, "count": 1}

    def list_alerts(self, limit=100, offset=0, query=None, ack=None):
        """Paged alert listing with optional free-text search and ack filter.

        query: case-insensitive substring across rule name, agent and data.
        ack:   None = all; True = only acknowledged; False = only unacknowledged.
        """
        where, params = [], []
        if query:
            where.append("(rule_name LIKE ? OR agent LIKE ? OR data LIKE ?)")
            params.extend([f"%{query}%"] * 3)
        if ack is not None:
            where.append("ack = ?")
            params.append(1 if ack else 0)
        sql = ("SELECT id, timestamp, rule_id, rule_level, rule_name,"
               " description, agent, event_type, data, count, last_seen, ack,"
               " original_level, decayed, decoded FROM alerts")
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        with self.lock, self._connect() as db:
            rows = db.execute(sql, params).fetchall()
        return [{
            "id": r[0], "timestamp": r[1],
            "rule": {"id": r[2], "level": r[3], "name": r[4],
                     "description": r[5],
                     "original_level": r[12] if r[12] is not None else r[3],
                     "decayed": bool(r[13])},
            "agent": r[6], "event_type": r[7], "data": r[8],
            "count": r[9] or 1, "last_seen": r[10] or r[1],
            "ack": bool(r[11]),
            "decoded": json.loads(r[14]) if r[14] else None,
        } for r in rows]

    def ack_alerts(self, alert_ids):
        """Mark alerts as acknowledged (analyst triage). Returns rows updated."""
        ids = [int(i) for i in alert_ids]
        if not ids:
            return 0
        placeholders = ",".join("?" for _ in ids)
        with self.lock, self._connect() as db:
            cur = db.execute(
                f"UPDATE alerts SET ack=1 WHERE id IN ({placeholders})", ids)
            return cur.rowcount

    # ---------- stats (for the dashboard / CLI) ----------
    def stats(self):
        with self.lock, self._connect() as db:
            total_alerts = db.execute(
                "SELECT COALESCE(SUM(count), 0) FROM alerts").fetchone()[0]
            by_level = dict(db.execute(
                "SELECT rule_level, SUM(count) FROM alerts GROUP BY rule_level"
            ).fetchall())
            total_agents = db.execute("SELECT COUNT(*) FROM agents").fetchone()[0]
            active_agents = db.execute(
                "SELECT COUNT(*) FROM agents WHERE last_seen >= ?",
                (time.time() - ONLINE_WINDOW,)).fetchone()[0]
            unacked = db.execute(
                "SELECT COALESCE(SUM(count), 0) FROM alerts WHERE ack=0"
            ).fetchone()[0]
        return {
            "total_alerts": total_alerts,
            "unacked": unacked,
            "alerts_by_level": by_level,
            "total_agents": total_agents,
            "active_agents": active_agents,
            "high_severity": sum(c for lvl, c in by_level.items()
                                 if lvl is not None and lvl >= 10),
        }

    def analytics(self, rule_tactics=None):
        """Data for the dashboard charts.

        - per_minute: alert count for each of the last 60 minutes
          (bucket key = 'YYYY-MM-DD HH:MM', matching the stored timestamp text)
        - top_rules: noisiest rules, like Wazuh dashboards' top rule widget
        - by_tactic: alert counts grouped by MITRE ATT&CK tactic; needs the
          caller to pass {rule_id: tactic} (the engine knows the ruleset)
        """
        with self.lock, self._connect() as db:
            rows = dict(db.execute(
                "SELECT substr(timestamp, 1, 16), SUM(count) FROM alerts"
                " GROUP BY 1").fetchall())
            top_rules = db.execute(
                "SELECT rule_id, rule_name, SUM(count) AS c FROM alerts"
                " GROUP BY rule_id, rule_name ORDER BY c DESC LIMIT 5"
            ).fetchall()
            by_level = dict(db.execute(
                "SELECT rule_level, SUM(count) FROM alerts GROUP BY rule_level"
            ).fetchall())
            per_rule = dict(db.execute(
                "SELECT rule_id, SUM(count) FROM alerts GROUP BY rule_id"
            ).fetchall())
        now = time.time()
        per_minute = []
        for i in range(59, -1, -1):
            key = time.strftime("%Y-%m-%d %H:%M", time.localtime(now - i * 60))
            per_minute.append({"bucket": key[11:], "count": rows.get(key, 0)})
        by_tactic = {}
        if rule_tactics is not None:
            for rule_id, count in per_rule.items():
                tactic = rule_tactics.get(rule_id, "Unmapped")
                by_tactic[tactic] = by_tactic.get(tactic, 0) + count
        return {
            "per_minute": per_minute,
            "top_rules": [{"rule_id": r[0], "rule_name": r[1], "count": r[2]}
                          for r in top_rules],
            "by_level": {str(k): v for k, v in by_level.items()},
            "by_tactic": by_tactic,
        }

    def purge_alerts(self, keep_days):
        """Delete alerts older than `keep_days` days (retention policy).

        Timestamps are stored as 'YYYY-MM-DD HH:MM:SS' local time, so a
        string comparison against the same format is a correct date filter.
        """
        cutoff = time.strftime("%Y-%m-%d %H:%M:%S",
                               time.localtime(time.time() - keep_days * 86400))
        with self.lock, self._connect() as db:
            cur = db.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))
            return cur.rowcount
