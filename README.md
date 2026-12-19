# mini-wazuh

![tests](https://github.com/XingyunXing789/wazuh-study-project/actions/workflows/tests.yml/badge.svg)

An educational, from-scratch rebuild of the core architecture of
[Wazuh](https://github.com/wazuh/wazuh) — the open-source security platform (XDR/SIEM) —
written in pure Python (standard library only by default; an optional
`cryptography` install enables real AES-256-GCM).

> Study project. Not affiliated with Wazuh; do not use in production.
> Note: the Wazuh reference project is GPLv2/AGPLv3 — this is an independent
> re-implementation written from scratch for learning; no reference code was copied.

## What it implements

| Capability | Mini version | Wazuh counterpart |
|---|---|---|
| Agent daemon | `mini_wazuh/agent/client_agent.py` | `src/client-agent/` |
| Log collection (multi-file tail) | `mini_wazuh/agent/logcollector.py` | `src/logcollector/` |
| File integrity monitoring (SHA256 + size/mtime, ignore lists) | `mini_wazuh/agent/syscheck.py` | `src/syscheckd/` |
| Encrypted transport: **AES-256-GCM** when `cryptography` is installed, else stdlib XOR+HMAC; self-describing frames | `mini_wazuh/protocol.py` | `src/shared/` (AES) |
| **Ruleset auto-reload** (watches rules.json, 2 s poll) | `run_manager._watch_rules` | SIGHUP ruleset reload |
| **Per-agent enrollment keys** (unique key issued at first contact, spoof rejection) | `manager/remoted.py` + `agent/client_agent.py` | `src/os_auth/` + `src/remoted/` |
| **Config files** (agent.conf.json / manager.conf.json, validated) | `mini_wazuh/config.py` | `etc/ossec.conf` |
| **Alert retention** (purge old alerts) | `store.purge_alerts` + `mw.py purge` | indexer lifecycle policy |
| Event receiver on port **1514** | `mini_wazuh/manager/remoted.py` | `src/remoted/` |
| **Alert deduplication** (identical alerts folded within a window, ×N badge) | `store.save_alert` | indexer aggregation |
| **Alert text search** (`?q=` + dashboard search box) | `store.list_alerts` | API query filters |
| **Alert acknowledgment** (bulk checkboxes + ack badge, unacked stat) | `store.ack_alerts` + dashboard | alert status in the Wazuh UI |
| **Severity decay** (`decay`: level falls on repeated firings, with floor) | `engine._effective_level` | noise suppression in rule tuning |
| **Decoders** (raw log -> structured fields: program, user, srcip) | `manager/decoders.py` + `engine._fields_match` | analysisd decoder chain |
| **Config push** (manager serves `shared/agent.conf.json`; agent applies interval + ignore patterns) | `remoted._send_config` + `agent.request_config` | remoted serving shared agent.conf |
| **Event queue** (bounded FIFO between receivers and the pipeline, drop-oldest on overflow) | `manager/queue.py` + `run_manager` wiring | remoted -> analysisd queue |
| **Alert pagination** (`/alerts?offset=`) | `api/server.py` | API pagination |
| Rule engine with regex rules, **frequency** rules and **cross-agent correlation** | `mini_wazuh/manager/engine.py` | `src/engine/` (v5) / `analysisd` (v4) |
| **Rule tester** (dry-run, counters untouched) | `engine.test` + `POST /rules/test` + `mw.py test` | `wazuh-logtest` |
| **Alert CSV export** | `GET /alerts/export` + `mw.py export` | API alert export |
| **Per-rule enable/disable** from manager config | `disabled_rules` in `manager.conf.json` | `<rule>` overrides |
| **MITRE ATT&CK tags** on rules and alerts | `mini_wazuh/ruleset/rules.json` | ruleset MITRE mappings |
| Active response (**block_ip** → blocklist) | `mini_wazuh/manager/active_response.py` | `src/os_execd/` |
| Vulnerability detection lite (package inventory vs CVE feed) | `mini_wazuh/manager/vuln.py` | `src/wazuh_modules/vulnerability_scanner/` |
| Agent registry in **SQLite** + heartbeat/offline detection | `mini_wazuh/manager/store.py` | `src/wazuh_db/` |
| REST API on port **55000** (bearer-token auth, query filters) | `mini_wazuh/api/server.py` | `api/` + `framework/` |
| Web dashboard (auto-refresh, line/severity/tactic charts) | `mini_wazuh/api/dashboard.html` | `wazuh-dashboard` |
| CLI client | `mw.py` | `manage_agents` / `wazuh-control` |

## Quickstart

```powershell
# terminal 1 — the manager (remoted + engine + API + dashboard)
python run_manager.py

# terminal 2 — an agent
python run_agent.py

# extra agents share the same config file via flags
python run_agent.py --name agent-2 --interval 2
python run_agent.py --name agent-3 --manager-host 127.0.0.1
```

> Optional: `python -m pip install cryptography` upgrades the agent-manager
> transport from the learning XOR layer to real AES-256-GCM. Nothing else changes.

Then open **http://127.0.0.1:55000/** — the dashboard shows agents, alerts and rules,
refreshing every 3 seconds.

### Trigger detections

```powershell
# file integrity monitoring (watched/ is scanned every 5 s)
echo hello > mini_wazuh\watched\test.txt          # -> file_added (L3)
echo changed >> mini_wazuh\watched\test.txt       # -> file_modified (L5)
del mini_wazuh\watched\test.txt                   # -> file_deleted (L7)

# brute-force rule: 3 failures within 60 s -> L10 alert + active response
echo "Failed password for root from 10.0.0.8" >> mini_wazuh\watched\sample.log
python mw.py blocklist                            # see the blocked IP
```

### CLI

```powershell
python mw.py status      # agents + alert counters
python mw.py alerts 20 --offset 20   # latest alerts, paged
python mw.py alerts -q "password"    # search rule / agent / data
python mw.py ack 12 13               # mark alerts acknowledged
python mw.py rules       # loaded rules (incl. frequency / response / MITRE flags)
python mw.py reload      # hot-reload the ruleset on the manager
python mw.py purge 30    # retention: delete alerts older than 30 days
python mw.py test "Failed password for root"   # dry-run: which rules match?
python mw.py export alerts.csv                 # export alerts as CSV
```

### Tests & CI

```powershell
python -m unittest discover -s tests -p "test_*.py" -v   # unit tests
python tests/smoke_test.py                               # end-to-end
```

GitHub Actions runs both on Python 3.10/3.11/3.12 for every push
(`.github/workflows/tests.yml`).

## Configuration

Two JSON files, designed like `ossec.conf` but beginner-friendly:

| File | Applies to | Key settings |
|---|---|---|
| `mini_wazuh/agent.conf.json` | `run_agent.py` | `name`, `manager_host`, `manager_port`, `interval`, `watch_dirs`, `log_files`, `ignore_patterns`, `key_file` |
| `mini_wazuh/manager.conf.json` | `run_manager.py` | `host`, `remote_port`, `api_port`, `data_dir`, `retention_days`, `disabled_rules`, `auto_reload`, `dedup_window` |

- Defaults live in `mini_wazuh/config.py`; a config file only overrides what it
  needs (deep merge). **Unknown keys raise a clear error** — typos like
  `watch_dir` vs `watch_dirs` are caught at startup instead of failing silently.
- Relative paths are resolved against the project root.
- `retention_days > 0` purges old alerts automatically on every manager start.
- `disabled_rules` (manager): rule ids that stay loaded but never fire — e.g.
  `[100001]` shows a grey "disabled" badge in the dashboard and
  `mw.py rules`, exactly like turning off a rule in the real manager UI.
- `auto_reload` (manager, default `true`): the manager polls `rules.json` every
  2 seconds and hot-reloads on change — no restart, no manual reload.
- `dedup_window` (manager, default `60`): identical alerts (same rule, agent,
  type and data) inside this many seconds are folded into one row with a
  `count` and refreshed `last_seen`; the dashboard shows a `×N` badge.
  `0` disables deduplication.
- **Rules**: `mini_wazuh/ruleset/rules.json` — each rule has `id`, `level`, `name`,
  `applies_to` (`log`/`integrity`), regex `pattern`, optional
  `frequency` (`{"count": N, "seconds": T}`), optional `"correlate": "all_agents"`
  (one shared counter across every agent — distributed-attack detection), optional
  `decay` (`{"after": N, "step": S, "floor": L, "seconds": T}` — lower the level
  on repeated firings), optional `fields` (decoded-field conditions, e.g.
  `{"program": "sshd"}` — the rule only fires when the decoder tagged the line
  with that program), optional `response` (`block_ip`) and optional `mitre`
  (`{"id", "tactic", "name"}`).
  Hot-reload with `python mw.py reload` or `POST /rules/reload`.
- **CVE feed**: `mini_wazuh/ruleset/vuln_feed.json` — matched against the agent's
  Python package inventory every minute.
- **API auth**: the manager generates `mini_wazuh/data/api_token.txt` on first
  start; every API call needs `Authorization: Bearer <token>` (the dashboard
  gets it injected automatically; `mw.py` reads the file for you).
- **Data**: `mini_wazuh/data/` — SQLite DB (`mini_wazuh.db`), `api_token.txt`,
  `agent_keys.json` (per-agent enrollment keys), `blocklist.txt`.

## API

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | web dashboard |
| GET | `/stats` | alert/agent counters |
| GET | `/agents` | agents + online/offline status |
| GET | `/alerts?limit=N` | latest alerts |
| GET | `/rules` | loaded rules |
| GET | `/analytics` | per-minute alert counts, severity distribution, top rules |
| POST | `/agents` | manual registration |
| POST | `/rules/reload` | reload ruleset |

## Project structure

```
mini_wazuh/
├── agent/            client_agent.py (enrollment + loop) · logcollector.py · syscheck.py
├── manager/          remoted.py · engine.py · store.py · wazuh_db.py
│                     active_response.py · vuln.py
├── api/              server.py (token auth) · dashboard.html (charts)
├── ruleset/          rules.json (frequency/correlate/mitre) · vuln_feed.json
├── protocol.py       framed 'encrypted' transport with per-agent keys
├── config.py         ossec.conf-style JSON config loader (agent/manager)
├── agent.conf.json   -> run_agent.py settings
├── manager.conf.json -> run_manager.py settings
└── data/             runtime state (gitignored)
run_manager.py  run_agent.py  mw.py
tests/          test_engine.py · test_config.py · test_api.py · smoke_test.py
.github/        workflows/tests.yml (CI: unit + smoke on 3.10–3.12)
```

## Ideas for your own improvements

- expose queue stats (`processed`, `dropped`) on the dashboard
- TLS certificates for the API instead of a bearer token
- rule groups / tags for dashboard filtering

## License

All rights reserved for now. The license will be decided as the project evolves.
Feedback, issues and discussions are welcome.
For permission to use, please open an issue or contact me.
