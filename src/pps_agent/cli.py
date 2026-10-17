"""Command-line entry point for `pps-agent`."""

import argparse
import platform

from pps_agent import __version__
from pps_contracts import SCHEMA_VERSION


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pps-agent", description="Pocket Packet Sniffer agent")
    parser.add_argument("--version", action="version", version=f"pps-agent {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="show agent and host information")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "status":
        print(f"pps-agent {__version__} (schema {SCHEMA_VERSION}) on {platform.system()}")
        return 0
    build_parser().print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
