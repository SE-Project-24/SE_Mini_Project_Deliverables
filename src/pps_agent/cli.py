"""Command-line entry point for `pps-agent`."""

import argparse
import platform
import sys
from pathlib import Path

from pps_agent import __version__
from pps_agent.importer import InvalidCaptureFileError, import_pcap
from pps_contracts import SCHEMA_VERSION


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pps-agent", description="Pocket Packet Sniffer agent")
    parser.add_argument("--version", action="version", version=f"pps-agent {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="show agent and host information")
    imp = sub.add_parser("import", help="analyse an existing .pcap/.pcapng file as a session")
    imp.add_argument("file", type=Path)
    imp.add_argument("--agent-id", default="local")
    imp.add_argument("--results-root", type=Path, default=Path("results"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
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
    build_parser().print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
