"""NTC-06 / NFR-07: visible dashboard refresh with ten agents reporting (#76, #75).

Starts a central service and ten separately registered `pps-agent report` processes
that each report every second, signs in to the dashboard in a real browser
(Playwright), and records the moment the dashboard's "last updated" time changes,
for 60 seconds. Complements scripts/measure_nfr_resources.py, which times the API.

Usage: python scripts/measure_browser_refresh.py [--browser chromium] [--output FILE]
"""

import argparse
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import UTC, datetime
from http.cookiejar import CookieJar
from itertools import pairwise
from pathlib import Path
from uuid import uuid4

from playwright.sync_api import expect, sync_playwright

AGENTS, OBSERVE_SECONDS = 10, 60
USER, PASSWORD = "ntc06-admin", "Ntc06-Refresh-Pass!"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(opener, url, body):
    request = urllib.request.Request(url, json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
    with opener.open(request, timeout=10) as response:
        return json.loads(response.read())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", default="chromium", choices=["chromium", "firefox"])
    parser.add_argument("--output", type=Path, default=Path("results/ntc06_browser_refresh.json"))
    args = parser.parse_args()

    from pps_agent.session import Session
    from pps_agent.session_store import SessionStore

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    processes = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        env = {"PPS_RESULTS_ROOT": str(tmp / "central"), "PPS_BOOTSTRAP_ADMIN_USERNAME": USER,
               "PPS_BOOTSTRAP_ADMIN_PASSWORD": PASSWORD}
        server = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "pps_central.app:app", "--host", "127.0.0.1",
             "--port", str(port), "--log-level", "warning"],
            env={**os.environ, **env})
        processes.append(server)
        try:
            for _ in range(100):
                try:
                    urllib.request.urlopen(f"{base}/api/v1/health", timeout=1)
                    break
                except OSError:
                    time.sleep(0.2)

            admin = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
            post(admin, f"{base}/api/v1/auth/login", {"username": USER, "password": PASSWORD})
            for n in range(AGENTS):
                name = f"agent-{n + 1:02d}"
                key = post(admin, f"{base}/api/v1/agents", {"name": name})["api_key"]
                root = tmp / name
                root.mkdir()
                with SessionStore(root / "sessions.db") as store:
                    now = datetime.now(UTC)
                    store.save(Session(uuid4(), "eth0", now, root / "capture.pcapng", now,
                                       agent_id=name))
                processes.append(subprocess.Popen(
                    [sys.executable, "-m", "pps_agent.cli", "report", "--server", base,
                     "--key", key, "--results-root", str(root), "--interval", "1"],
                    stdout=subprocess.DEVNULL))

            with sync_playwright() as p:
                browser = getattr(p, args.browser).launch()
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                page.goto(base + "/")
                page.fill("#login-username", USER)
                page.fill("#login-password", PASSWORD)
                signed_in = time.perf_counter()
                page.click("#login-form button[type=submit]")
                online = page.locator("#agents-body tr", has_text="online")
                expect(online).to_have_count(AGENTS, timeout=30000)
                all_online_after = time.perf_counter() - signed_in

                # Record every visible change of the "last updated" time.
                page.evaluate("""() => {
                    window.__updates = [];
                    new MutationObserver(() => window.__updates.push(performance.now()))
                        .observe(document.getElementById('updated'), {childList: true, characterData: true, subtree: true});
                }""")
                time.sleep(OBSERVE_SECONDS)
                updates = page.evaluate("window.__updates")
                rows = page.locator("#agents-body tr").count()
                still_online = online.count()
                browser_version = browser.version
                browser.close()
        finally:
            for proc in processes:
                proc.terminate()
            for proc in processes:
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()

    gaps = [round((b - a) / 1000, 3) for a, b in pairwise(updates)]
    result = {
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "environment": {"os": platform.platform(), "python": platform.python_version(),
                        "browser": f"{args.browser} {browser_version}"},
        "agents": AGENTS, "report_interval_s": 1, "observe_s": OBSERVE_SECONDS,
        "seconds_until_all_agents_online_after_sign_in": round(all_online_after, 2),
        "agent_rows_at_end": rows, "agents_online_at_end": still_online,
        "visible_refreshes": len(updates),
        "refresh_interval_s": {"min": min(gaps), "mean": round(statistics.fmean(gaps), 3),
                               "max": max(gaps)},
        "refresh_intervals_s": gaps,
        "target": "dashboard refresh interval <= 10 s with 10 agents (NFR-07)",
        "met": max(gaps) <= 10 and still_online == AGENTS,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "refresh_intervals_s"}, indent=2))


if __name__ == "__main__":
    main()
