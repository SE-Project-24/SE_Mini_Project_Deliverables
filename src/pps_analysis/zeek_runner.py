"""Run Zeek on a capture file and collect the generated logs (SAD A-05, A-06).

Zeek runs either natively (`zeek` on PATH, e.g. Linux or WSL) or through the
official Docker image. Commands are built as argument lists with fixed options;
nothing from the caller is passed through a shell.

Usage: python -m pps_analysis.zeek_runner <capture.pcap> [--out DIR] [--mode native|docker]
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from pps_analysis.ap_evidence import load_allowlist, write_ap_evidence

DOCKER_IMAGE = os.environ.get("PPS_ZEEK_IMAGE", "zeek/zeek:9.0.0")
MODES = ("native", "docker")
# Stock and packaged PPS detection scripts loaded on every run.
SCRIPT_DIR = Path(__file__).resolve().parent / "zeek"
DEFAULT_SCRIPTS = (
    "protocols/http/detect-sql-injection",
    "protocols/ftp/detect-bruteforcing",
    "protocols/ssh/detect-bruteforcing",
    str(SCRIPT_DIR / "arp-spoof.zeek"),
    str(SCRIPT_DIR / "evil-twin.zeek"),
)


class ZeekUnavailableError(RuntimeError):
    """Neither a native Zeek install nor Docker could be found."""


@dataclass
class ZeekResult:
    returncode: int
    out_dir: Path
    logs: dict[str, Path] = field(default_factory=dict)
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def detect_mode() -> str:
    """Pick native Zeek if installed, else Docker. PPS_ZEEK_MODE overrides."""
    mode = os.environ.get("PPS_ZEEK_MODE")
    if mode:
        if mode not in MODES:
            raise ValueError(f"PPS_ZEEK_MODE must be one of {MODES}, got {mode!r}")
        return mode
    if shutil.which("zeek"):
        return "native"
    if shutil.which("docker"):
        return "docker"
    raise ZeekUnavailableError("Zeek not found: install Zeek or Docker (see docs/Zeek_Setup.md)")


def build_command(
    pcap: Path, out_dir: Path, mode: str, scripts: tuple[str, ...] = DEFAULT_SCRIPTS
) -> list[str]:
    # -C: ignore checksums (offloaded/synthetic captures); JSON logs for easy parsing
    zeek_args = ["-C", "LogAscii::use_json=T", *scripts]
    if mode == "native":
        return ["zeek", "-r", str(pcap.resolve()), *zeek_args]
    if mode == "docker":
        zeek_args = [f"/pps-scripts/{Path(arg).name}" if arg in DEFAULT_SCRIPTS
                     and Path(arg).is_absolute() else arg for arg in zeek_args]
        return [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{pcap.resolve().parent}:/pcap:ro",
            "-v", f"{out_dir.resolve()}:/out",
            "-v", f"{SCRIPT_DIR}:/pps-scripts:ro",
            "-w", "/out",
            DOCKER_IMAGE,
            "zeek", "-r", f"/pcap/{pcap.name}", *zeek_args,
        ]
    raise ValueError(f"unknown mode {mode!r}")


def collect_logs(out_dir: Path) -> dict[str, Path]:
    return {p.stem: p for p in sorted(out_dir.glob("*.log"))}


def run_zeek(
    pcap: Path,
    out_dir: Path,
    mode: str | None = None,
    timeout: int = 300,
    scripts: tuple[str, ...] = DEFAULT_SCRIPTS,
    ap_allowlist: Path | None = None,
) -> ZeekResult:
    pcap = Path(pcap)
    if not pcap.is_file():
        raise FileNotFoundError(pcap)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    mode = mode or detect_mode()
    if str(SCRIPT_DIR / "evil-twin.zeek") in scripts:
        evidence = out_dir / "pps-ap-evidence.zeek"
        policy = ap_allowlist or os.environ.get("PPS_AP_ALLOWLIST")
        try:
            write_ap_evidence(pcap, evidence, load_allowlist(Path(policy) if policy else None))
        except (OSError, ValueError, TypeError, EOFError) as exc:
            return ZeekResult(1, out_dir, stderr=f"AP evidence preparation failed: {exc}")
        scripts = (*scripts, str(evidence.resolve()) if mode == "native"
                   else "/out/pps-ap-evidence.zeek")
    proc = subprocess.run(
        build_command(pcap, out_dir, mode, scripts),
        cwd=out_dir, capture_output=True, text=True, timeout=timeout, check=False,
    )
    return ZeekResult(proc.returncode, out_dir, collect_logs(out_dir), proc.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pps_analysis.zeek_runner")
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--out", type=Path, help="log directory (default: a temp dir)")
    parser.add_argument("--mode", choices=MODES, help="default: auto-detect")
    parser.add_argument("--ap-allowlist", type=Path, help="JSON SSID-to-BSSID allowlist")
    parser.add_argument("--lines", type=int, default=3, help="lines to print per log")
    args = parser.parse_args(argv)

    out_dir = args.out or Path(tempfile.mkdtemp(prefix="pps-zeek-"))
    try:
        result = run_zeek(args.pcap, out_dir, args.mode, ap_allowlist=args.ap_allowlist)
    except (ZeekUnavailableError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not result.ok:
        print(f"zeek failed ({result.returncode}):\n{result.stderr}", file=sys.stderr)
        return 1

    print(f"Zeek logs in {result.out_dir}")
    for name, path in result.logs.items():
        lines = path.read_text(encoding="utf-8").splitlines()
        print(f"\n== {name}.log ({len(lines)} entries) ==")
        for line in lines[: args.lines]:
            print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
