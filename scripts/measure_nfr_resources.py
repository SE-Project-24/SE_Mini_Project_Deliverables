"""Reproducible NTC-05/06 measurements; see docs/Resource_Scalability.md.

Run with the project installed plus psutil and httpx. No capture privileges needed.
This measures replay/recording and the dashboard API, not live NICs or browser rendering.
"""

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx
import psutil


def replay_worker(root, fixture):
    from scapy.utils import RawPcapReader

    from pps_agent.recorder import SessionRecorder
    from pps_agent.reporter import build_report

    # Load production reporting modules before idle sampling.
    build_report(root)
    (root / "ready").touch()
    while not (root / "go").exists():
        time.sleep(0.05)
    count = 0
    started = time.monotonic()
    with SessionRecorder("offline-replay", root) as recorder:
        while time.monotonic() - started < 30:
            with RawPcapReader(str(fixture)) as reader:
                for frame, metadata in reader:
                    recorder.write_frame(frame, original_length=metadata.wirelen)
                    count += 1
                    # Defined light-office proxy: at most 1000 frames/s.
                    time.sleep(0.001)
    (root / "worker.json").write_text(json.dumps({
        "frames": count, "elapsed_s": time.monotonic() - started,
        "pcapng_bytes": recorder.session.file_path.stat().st_size,
    }))


def sample(process):
    return {"monotonic_s": time.monotonic(),
            "rss_bytes": process.memory_info().rss,
            "cpu_percent_one_core": process.cpu_percent()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("results/nfr76.json"))
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/http_dns.pcap"
    if args.worker:
        replay_worker(args.worker, fixture)
        return

    result = {"utc": datetime.now(UTC).isoformat(),
              "platform": platform.platform(), "python": sys.version,
              "versions": {name: importlib.metadata.version(name)
                           for name in ("psutil", "scapy", "fastapi", "uvicorn", "httpx")},
              "logical_cpus": psutil.cpu_count(), "host_ram_bytes": psutil.virtual_memory().total,
              "base_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "fixture_sha256": hashlib.sha256(fixture.read_bytes()).hexdigest(),
              "limitations": ["Single host, loopback HTTP, synthetic session metadata",
                              "Offline replay at <=1000 frames/s; no NIC acquisition or Zeek",
                              "API polling only; browser rendering/refresh remains unmeasured"]}
    children = []
    try:
        with tempfile.TemporaryDirectory(prefix="pps-nfr76-") as temporary:
            root = Path(temporary)
            worker_root = root / "resource-agent"
            worker_root.mkdir()
            worker = subprocess.Popen([sys.executable, __file__, "--worker", str(worker_root)])
            children.append(worker)
            deadline = time.monotonic() + 30
            while not (worker_root / "ready").exists():
                if worker.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Resource worker failed to start")
                time.sleep(0.1)
            process = psutil.Process(worker.pid)
            process.cpu_percent()
            idle = []
            for _ in range(5):
                time.sleep(1)
                idle.append(sample(process))
            (worker_root / "go").touch()
            active = []
            while worker.poll() is None:
                time.sleep(1)
                try:
                    active.append(sample(process))
                except psutil.NoSuchProcess:
                    break
            if worker.wait() != 0:
                raise RuntimeError("Replay failed")
            if json.loads((worker_root / "worker.json").read_text())["frames"] <= 0:
                raise RuntimeError("No frames recorded")
            result["resource"] = {"idle_samples": idle, "replay_samples": active,
                                  "workload": json.loads((worker_root / "worker.json").read_text())}

            password = uuid4().hex
            env = {**os.environ, "PPS_RESULTS_ROOT": str(root / "central"),
                   "PPS_BOOTSTRAP_ADMIN_USERNAME": "measurement-admin",
                   "PPS_BOOTSTRAP_ADMIN_PASSWORD": password, "PPS_COOKIE_SECURE": "false"}
            server = subprocess.Popen([sys.executable, "-m", "uvicorn", "pps_central.app:app",
                                       "--host", "127.0.0.1", "--port", str(args.port)],
                                      env=env, stdout=subprocess.DEVNULL)
            children.append(server)
            url = f"http://127.0.0.1:{args.port}"
            with httpx.Client(base_url=url, timeout=10, trust_env=False) as client:
                deadline = time.monotonic() + 30
                while True:
                    try:
                        client.get("/api/v1/health").raise_for_status()
                        break
                    except httpx.TransportError:
                        if server.poll() is not None or time.monotonic() > deadline:
                            raise RuntimeError("Central failed to start")
                        time.sleep(0.1)
                client.post("/api/v1/auth/login", json={"username": "measurement-admin",
                                                       "password": password}).raise_for_status()
                from pps_agent.session import Session
                from pps_agent.session_store import SessionStore

                reporters = []
                for i in range(10):
                    response = client.post("/api/v1/agents", json={"name": f"nfr-agent-{i}"})
                    response.raise_for_status()
                    agent_root = root / f"agent-{i}"
                    agent_root.mkdir()
                    with SessionStore(agent_root / "sessions.db") as store:
                        store.save(Session(uuid4(), "synthetic", datetime.now(UTC),
                                           agent_root / "capture.pcap", datetime.now(UTC)))
                    reporter = subprocess.Popen([
                        sys.executable, "-m", "pps_agent.cli", "report", "--server", url,
                        "--results-root", str(agent_root), "--interval", "1"],
                        env={**os.environ, "PPS_AGENT_KEY": response.json()["api_key"]},
                        stdout=subprocess.DEVNULL)
                    reporters.append(reporter)
                    children.append(reporter)
                polls = []
                # Mirror the dashboard's 5-second cadence and five refresh endpoints.
                for _ in range(7):
                    time.sleep(5)
                    started = time.monotonic()
                    timings = {}
                    for endpoint in ("health", "interfaces", "agents", "alerts", "sessions"):
                        before = time.monotonic()
                        response = client.get(f"/api/v1/{endpoint}")
                        response.raise_for_status()
                        timings[endpoint] = time.monotonic() - before
                        if endpoint == "agents":
                            agents = response.json()
                        if endpoint == "sessions":
                            sessions = response.json()
                    if any(p.poll() is not None for p in reporters):
                        raise RuntimeError("A reporter exited")
                    online = sum(a["online"] for a in agents)
                    if online != 10 or len(sessions) != 10:
                        raise RuntimeError(f"Expected 10 online agents/sessions: {online}/{len(sessions)}")
                    polls.append({"started_monotonic_s": started,
                                  "duration_s": time.monotonic() - started,
                                  "endpoint_seconds": timings, "online_agents": online,
                                  "sessions": len(sessions)})
                result["scalability"] = {"agent_processes": 10, "report_interval_s": 1,
                                         "polls": polls}
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(args.output)


if __name__ == "__main__":
    main()
