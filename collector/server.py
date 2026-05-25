"""
Collector — the central server that receives events from agents.

Uses stdlib http.server to avoid a Flask/FastAPI dependency. For a real
deployment you'd swap in a proper async framework with TLS, authentication,
and queue-backed processing — but for a study project this is the right
amount of moving parts.

POST /events {event JSON}  -> stores in SQLite, evaluates against rules,
                              writes alerts to alert_log.jsonl
GET /alerts                -> returns recent alerts as JSON
GET /events                -> returns recent events as JSON
"""
import json
import sqlite3
import threading
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler

from .engine import RuleEngine
from . import audit


class Collector:
    """Stateful component — holds DB, rule engine, audit log."""
    def __init__(self, db_path: Path, rules_dir: Path, alert_log: Path):
        self.db_path = db_path
        self.alert_log = alert_log
        self.engine = RuleEngine.from_dir(rules_dir)
        self.lock = threading.Lock()
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    host TEXT NOT NULL,
                    type TEXT NOT NULL,
                    raw TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts)")

    def ingest(self, event: dict) -> list[dict]:
        """Store the event, run detection, return alerts (as dicts)."""
        with self.lock:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    "INSERT INTO events (ts, host, type, raw) VALUES (?, ?, ?, ?)",
                    (event.get("ts", 0), event.get("host", ""),
                     event.get("type", ""), json.dumps(event)),
                )
            alerts = self.engine.evaluate(event)
            alert_dicts = []
            for a in alerts:
                d = a.to_dict()
                audit.append(self.alert_log, d)
                alert_dicts.append(d)
            return alert_dicts

    def recent_alerts(self, limit: int = 50) -> list[dict]:
        if not self.alert_log.exists():
            return []
        lines = self.alert_log.read_text().splitlines()
        out = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line)["alert"])
            except Exception:
                pass
        return out

    def recent_events(self, limit: int = 50) -> list[dict]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT raw FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(r[0]) for r in rows]


# -----------------------------------------------------------------------------
# HTTP server wiring
# -----------------------------------------------------------------------------
def make_handler(collector: Collector):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            # Suppress default access log
            pass

        def _send_json(self, status, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/events":
                self._send_json(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", 0))
            try:
                body = self.rfile.read(length)
                event = json.loads(body)
            except json.JSONDecodeError:
                self._send_json(400, {"error": "invalid json"})
                return
            alerts = collector.ingest(event)
            for a in alerts:
                sev = a["severity"].upper()
                print(f"  [ALERT][{sev}] {a['rule_id']}: {a['description']}")
                if a["mitre_attack"]:
                    print(f"    → ATT&CK {a['mitre_attack']}")
            self._send_json(200, {"alerts_fired": len(alerts)})

        def do_GET(self):
            if self.path == "/alerts":
                self._send_json(200, collector.recent_alerts())
            elif self.path == "/events":
                self._send_json(200, collector.recent_events())
            else:
                self._send_json(404, {"error": "not found"})

    return Handler


def run_server(collector: Collector, host: str = "127.0.0.1", port: int = 8765):
    handler = make_handler(collector)
    server = HTTPServer((host, port), handler)
    print(f"collector listening on http://{host}:{port}")
    print(f"  loaded {len(collector.engine.rules)} detection rules")
    print(f"  events  → {collector.db_path}")
    print(f"  alerts  → {collector.alert_log}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")
