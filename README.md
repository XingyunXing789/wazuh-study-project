# mini-wazuh

An educational, from-scratch rebuild of the core architecture of
[Wazuh](https://github.com/wazuh/wazuh) — the open-source security platform (XDR/SIEM) —
written in pure Python (standard library only, zero dependencies).

> Study project. Not affiliated with Wazuh; do not use in production.
> License note: the Wazuh reference project is GPLv2/AGPLv3 — this rebuild is an
> independent re-implementation for learning, no reference code was copied.

## What it implements

| Capability | Mini version | Wazuh counterpart |
|---|---|---|
| Agent daemon | `mini_wazuh/agent/client_agent.py` | `src/client-agent/` |
| Log collection (multi-file tail) | `mini_wazuh/agent/logcollector.py` | `src/logcollector/` |
| File integrity monitoring (SHA256 + size/mtime, ignore lists) | `mini_wazuh/agent/syscheck.py` | `src/syscheckd/` |
| Encrypted framing protocol (XOR keystream + HMAC, length-prefixed) | `mini_wazuh/protocol.py` | `src/shared/` (AES) |
| **Per-agent enrollment keys** (unique key issued at first contact, spoof rejection) | `manager/remoted.py` + `agent/client_agent.py` | `src/os_auth/` + `src/remoted/` |
| Event receiver on port **1514** | `mini_wazuh/manager/remoted.py` | `src/remoted/` |
| Rule engine with regex rules, **frequency** rules and **cross-agent correlation** | `mini_wazuh/manager/engine.py` | `src/engine/` (v5) / `analysisd` (v4) |
| **MITRE ATT&CK tags** on rules and alerts | `mini_wazuh/ruleset/rules.json` | ruleset MITRE mappings |
| Active response (**block_ip** → blocklist) | `mini_wazuh/manager/active_response.py` | `src/os_execd/` |
| Vulnerability detection lite (package inventory vs CVE feed) | `mini_wazuh/manager/vuln.py` | `src/wazuh_modules/vulnerability_scanner/` |
| Agent registry in **SQLite** + heartbeat/offline detection | `mini_wazuh/manager/store.py` | `src/wazuh_db/` |
| REST API on port **55000** (bearer-token auth, query filters) | `mini_wazuh/api/server.py` | `api/` + `framework/` |
| Web dashboard (auto-refresh, analytics charts) | `mini_wazuh/api/dashboard.html` | `wazuh-dashboard` |
| CLI client | `mw.py` | `manage_agents` / `wazuh-control` |

## Quickstart

```powershell
# terminal 1 — the manager (remoted + engine + API + dashboard)
python run_manager.py

# terminal 2 — an agent
python run_agent.py
```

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
python mw.py alerts 20   # latest alerts
python mw.py rules       # loaded rules (incl. frequency / response flags)
python mw.py reload      # hot-reload the ruleset on the manager
```

### Tests

```powershell
python -m unittest tests.test_engine -v   # unit tests (engine + protocol)
python tests/smoke_test.py                # end-to-end (alt ports, temp data dir)
```

## Configuration

- **Rules**: `mini_wazuh/ruleset/rules.json` — each rule has `id`, `level`, `name`,
  `applies_to` (`log`/`integrity`), regex `pattern`, optional
  `frequency` (`{"count": N, "seconds": T}`), optional `"correlate": "all_agents"`
  (one shared counter across every agent — distributed-attack detection), optional
  `response` (`block_ip`) and optional `mitre` (`{"id", "tactic", "name"}`).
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
└── data/             runtime state (gitignored)
run_manager.py  run_agent.py  mw.py
tests/          test_engine.py · smoke_test.py
```

## Ideas for your own improvements

- real AES via the `cryptography` package (keep the enrollment handshake)
- agent-side config file (`agent.conf`) instead of constructor arguments
- alert severity decay / rule grouping by tactic
- multiple agents over the real network (change `manager_host`)
- replace the XOR layer after learning why it is not real crypto
