"""
CLI for both the agent and the collector.

Usage:
    # Start the collector:
    python -m endpoint_agent collector --rules rules/ --db events.db --alerts alerts.jsonl

    # In another terminal, run an agent (mock mode for demo):
    python -m endpoint_agent agent --mock --collector http://localhost:8765/events

    # Or run an agent against real osquery output:
    python -m endpoint_agent agent --osquery /var/log/osquery/osqueryd.results.log --collector http://localhost:8765/events

    # Verify alert log integrity:
    python -m endpoint_agent verify --alerts alerts.jsonl
"""
import sys
import time
import argparse
from pathlib import Path

from agent.agent import MockAgent, OSQueryAgent, ship
from collector.server import Collector, run_server
from collector import audit


def cmd_collector(args):
    collector = Collector(
        db_path=Path(args.db),
        rules_dir=Path(args.rules),
        alert_log=Path(args.alerts),
    )
    run_server(collector, host=args.host, port=args.port)


def cmd_agent(args):
    if args.mock:
        agent = MockAgent(scenario=args.scenario)
        print(f"[agent] mock mode, scenario={args.scenario}")
    else:
        agent = OSQueryAgent(Path(args.osquery))
        print(f"[agent] osquery mode, tailing {args.osquery}")
    sent = 0
    for event in agent.run():
        ship(event, args.collector)
        sent += 1
        print(f"[agent] sent #{sent}: {event['type']:8s} → {event.get('name') or event.get('path') or event.get('remote_ip')}")
        time.sleep(args.delay)
    print(f"[agent] done, sent {sent} events")


def cmd_verify(args):
    ok, msg = audit.verify(Path(args.alerts))
    print(("OK: " if ok else "FAIL: ") + msg)
    return 0 if ok else 1


def build_parser():
    p = argparse.ArgumentParser(prog="endpoint_agent")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collector", help="run the collector server")
    c.add_argument("--rules", default="rules", help="rules directory")
    c.add_argument("--db", default="events.db", help="SQLite events DB")
    c.add_argument("--alerts", default="alerts.jsonl", help="alert log path")
    c.add_argument("--host", default="127.0.0.1")
    c.add_argument("--port", type=int, default=8765)
    c.set_defaults(func=cmd_collector)

    a = sub.add_parser("agent", help="run the host agent")
    a.add_argument("--mock", action="store_true", help="use mock event generator")
    a.add_argument("--scenario", default="mixed", help="mock scenario name")
    a.add_argument("--osquery", help="path to osqueryd.results.log")
    a.add_argument("--collector", default="http://localhost:8765/events")
    a.add_argument("--delay", type=float, default=0.3, help="seconds between events")
    a.set_defaults(func=cmd_agent)

    v = sub.add_parser("verify", help="verify alert log integrity")
    v.add_argument("--alerts", default="alerts.jsonl")
    v.set_defaults(func=cmd_verify)

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
