# Endpoint Telemetry Agent & Detection Engine

A study-scale EDR (Endpoint Detection and Response) system: a host agent that ships process, file, and network telemetry to a central collector, which runs YAML-defined detection rules tagged with MITRE ATT&CK techniques and writes alerts to a tamper-evident audit log.

## Quickstart

```bash
pip install pyyaml pytest

# Run the test suite
pytest tests/ -v

# Terminal 1 — start the collector
python endpoint_agent.py collector --rules rules --db events.db --alerts alerts.jsonl

# Terminal 2 — run the mock agent (simulates an attack)
python endpoint_agent.py agent --mock --scenario mixed

# After the agent finishes, verify the audit chain
python endpoint_agent.py verify --alerts alerts.jsonl
```

You should see four alerts fire, mapped to ATT&CK techniques T1059, T1105, T1547, and T1571.

## What it does

The mock attack scenario walks through a classic macro-malware kill chain:

| Stage | Event | Detection | ATT&CK |
|---|---|---|---|
| Initial execution | Word spawns bash | `office_spawns_shell` | T1059 |
| Payload delivery | bash runs `curl ... \| sh` | `curl_pipe_shell` | T1105 + T1059 |
| Persistence | Drop file in `~/Library/LaunchAgents/` | `launchagent_persistence` | T1547.011 |
| C2 | Outbound to port 4444 | `suspicious_outbound_port` | T1571 |

Each rule lives in its own YAML file in `rules/`. Adding a new detection is a YAML edit — no code change needed.

## Architecture

```
┌──────────────────────────┐         ┌──────────────────────────────────┐
│    HOST AGENT            │         │         COLLECTOR (HTTP server)   │
│                          │         │                                   │
│  osquery results log     │         │  ┌────────────────────────────┐   │
│         OR               │         │  │  POST /events handler      │   │
│  MockAgent (synthetic)   │  HTTP   │  │   ↓                        │   │
│         │                │ POST    │  │  SQLite (events.db)        │   │
│         ▼                │────────►│  │   ↓                        │   │
│  normalize → event dict  │  JSON   │  │  RuleEngine (YAML rules)   │   │
│         │                │         │  │   ↓                        │   │
│         ▼                │         │  │  Alert →                   │   │
│  ship() over HTTP        │         │  │   tamper-evident JSONL log │   │
│                          │         │  └────────────────────────────┘   │
└──────────────────────────┘         └──────────────────────────────────┘
```

### Agent
Either tails `osqueryd.results.log` (real deployment) or generates a synthetic event stream (`MockAgent`, used by tests and demos). Both interfaces yield the same normalized event-dict format, so the collector doesn't care which one's running.

### Rule engine
Each rule is a YAML file with:
- `id`, `description`, `severity`, `mitre_attack` — metadata
- `event_type` — `process`, `file`, or `network`
- `match` — field/condition pairs that must all be true

Supported conditions: exact value, list (any-of), regex, contains, startswith, endswith. This is a minimal subset of what Sigma rules support — enough to express the detections that matter for an interview demo.

### Audit log
Every alert is appended to `alerts.jsonl` with `hash = SHA-256(prev_hash || canonical_json(alert))`. Editing or deleting any line breaks the chain, detectable by `verify`. Same construction as a Merkle log or Certificate Transparency.

## File tree

```
endpoint-agent/
├── agent/
│   ├── agent.py           # MockAgent + OSQueryAgent + ship()
│   └── events.py          # event schema (documented)
├── collector/
│   ├── engine.py          # YAML rule loader + matcher
│   ├── server.py          # HTTP collector + SQLite events store
│   └── audit.py           # SHA-256 hash-chained alert log
├── rules/
│   ├── office_spawns_shell.yml
│   ├── launchagent_persistence.yml
│   ├── curl_pipe_shell.yml
│   ├── suspicious_outbound_port.yml
│   └── cron_persistence.yml
├── tests/
│   └── test_engine.py     # 14 tests
└── endpoint_agent.py      # unified CLI
```

## Connecting to real osquery

The agent already supports it. Install osquery (`brew install osquery` on macOS, package on Linux), point `osqueryd` at a config file that schedules `process_events`, `file_events`, and `socket_events`, then:

```bash
sudo osqueryd --config_path=/path/to/osquery.conf &
python endpoint_agent.py agent --osquery /var/log/osquery/osqueryd.results.log
```

A minimal osquery config that produces the right events:

```json
{
  "options": {
    "disable_audit": "false",
    "audit_allow_config": "true",
    "audit_allow_process_events": "true",
    "audit_allow_sockets": "true"
  },
  "schedule": {
    "process_events": {
      "query": "SELECT * FROM process_events",
      "interval": 10
    },
    "file_events": {
      "query": "SELECT * FROM file_events",
      "interval": 10
    }
  },
  "file_paths": {
    "launchagents": [
      "/Users/%/Library/LaunchAgents/%%",
      "/Library/LaunchAgents/%%",
      "/Library/LaunchDaemons/%%"
    ]
  }
}
```

## Limitations

These are intentional — they're the first things to fix for a real deployment:

1. **No agent authentication.** Anyone who can reach the collector port can POST events and trigger alerts. Production would use mTLS with per-host certificates.
2. **No transport encryption.** HTTP, not HTTPS.
3. **Heuristic rules only.** No correlation across events, no statistical baselines, no behavioral analytics. A real EDR adds all of these.
4. **No response capability.** Real EDRs can kill processes, isolate hosts from the network, and quarantine files. This project only detects.
5. **Detection runs synchronously inside the HTTP handler.** Fine for a study scale, but a busy collector would queue events to workers.
6. **Audit log is tamper-EVIDENT, not tamper-PROOF.** An attacker with write access who can replay from genesis won't be caught. The mitigation is to pin the latest hash externally.

## Tests

```bash
pytest tests/ -v   # 14 tests
```

Covered: rule loading from YAML, exact/list/regex/contains matching, multi-condition AND semantics, event-type filtering, real-rule end-to-end matching (office macro, LaunchAgent, curl pipe, benign), and audit-log chain verification including detection of edits and deletions.
