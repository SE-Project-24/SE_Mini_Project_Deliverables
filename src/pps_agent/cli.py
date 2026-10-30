"""Command-line entry point for `pps-agent`."""

import argparse
import asyncio
import json
import os
import platform
import sys
import time
from pathlib import Path

from pps_agent import __version__
from pps_agent.importer import InvalidCaptureFileError, import_pcap
from pps_agent.reporter import ReportError, build_report, send_report
from pps_agent.session_store import DEFAULT_RETENTION, SessionStore
from pps_contracts import SCHEMA_VERSION


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pps-agent", description="Pocket Packet Sniffer agent")
    parser.add_argument("--version", action="version", version=f"pps-agent {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="show agent and host information")

    wifi = sub.add_parser("wifi", help="inspect Wi-Fi monitor-mode support")
    wifi.add_argument("interface")
    ble = sub.add_parser("ble", help="scan host Bluetooth advertisements")
    ble.add_argument("--duration", type=float, default=5)
    ble.add_argument("--results-root", type=Path, default=Path("results"))

    imp = sub.add_parser("import", help="analyse an existing .pcap/.pcapng file as a session")
    imp.add_argument("file", type=Path)
    imp.add_argument("--agent-id", default="local")
    imp.add_argument("--results-root", type=Path, default=Path("results"))

    sess = sub.add_parser("sessions", help="manage and list captured sessions")
    sess_sub = sess.add_subparsers(dest="subcommand")

    sess_list = sess_sub.add_parser("list", help="list retained sessions")
    sess_list.add_argument("--agent-id", default=None)
    sess_list.add_argument("--limit", type=int, default=DEFAULT_RETENTION)
    sess_list.add_argument("--results-root", type=Path, default=Path("results"))

    sess_prune = sess_sub.add_parser("prune", help="prune older sessions beyond retention limit")
    sess_prune.add_argument("--agent-id", default=None)
    sess_prune.add_argument("--keep", type=int, default=DEFAULT_RETENTION)
    sess_prune.add_argument("--results-root", type=Path, default=Path("results"))

    rep = sub.add_parser("report", help="send sessions and alerts to the central service")
    rep.add_argument("--server", default=os.environ.get("PPS_SERVER", "https://127.0.0.1:8000"))
    rep.add_argument("--cafile", default=os.environ.get("PPS_CA_FILE"),
                     help="certificate to trust for the server (default: PPS_CA_FILE)")
    rep.add_argument("--key", default=os.environ.get("PPS_AGENT_KEY"),
                     help="agent API key (default: PPS_AGENT_KEY)")
    rep.add_argument("--results-root", type=Path, default=Path("results"))
    rep.add_argument("--interval", type=float, default=0,
                     help="keep reporting every N seconds (default: report once)")

    return parser


def report_once(args) -> int:
    try:
        result = send_report(args.server, args.key, build_report(args.results_root),
                             cafile=args.cafile)
    except ReportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"reported {result['sessions']} session(s), {result['new_alerts']} new alert(s) "
          f"as {result['agent']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "wifi":
        from pps_capture.wifi import monitor_capability
        capability = monitor_capability(args.interface)
        print(capability["message"])
        return 0 if capability["ready"] else 1
    if args.command == "report":
        if not args.key:
            print("error: no API key: pass --key or set PPS_AGENT_KEY", file=sys.stderr)
            return 2
        if args.interval <= 0:
            return report_once(args)
        while True:  # stop with Ctrl+C
            report_once(args)
            time.sleep(args.interval)
    if args.command == "ble":
        from pps_capture.ble import BLECaptureError, scan_ble
        try:
            print(json.dumps(asyncio.run(scan_ble(args.results_root, args.duration)), indent=2))
        except (BLECaptureError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return 0
    if args.command == "status":
        print(f"pps-agent {__version__} (schema {SCHEMA_VERSION}) on {platform.system()}")
        return 0
    if args.command == "import":
        try:
            session, result = import_pcap(args.file, args.agent_id, args.results_root)
        except InvalidCaptureFileError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"session {session.id}: analysis {result.status.value}, {len(result.alerts)} alert(s)")
        return 0 if result.status.value == "succeeded" else 1
    if args.command == "sessions":
        if not args.subcommand:
            parser.print_help()
            return 0
        db_path = args.results_root / "sessions.db"
        with SessionStore(db_path) as store:
            if args.subcommand == "list":
                sessions = store.list_sessions(agent_id=args.agent_id, limit=args.limit)
                print(f"Retained sessions ({len(sessions)}):")
                for s in sessions:
                    print(
                        f"  {s.id} [{s.agent_id}] {s.interface} {s.start_time.isoformat()} {s.status}"
                    )
                return 0
            if args.subcommand == "prune":
                pruned = store.prune(agent_id=args.agent_id, keep_last=args.keep)
                print(f"Pruned {len(pruned)} older session(s)")
                return 0
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
