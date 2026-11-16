# Branch Coverage Report

**Project:** Pocket Packet Sniffer (PPS)
**Prepared by:** Akshat Sharma
**Date:** 16 Nov 2026 (first version 5 Nov 2026, re-measured on the final Sprint 3 code)
**Issue:** #74 (Sprint 3)

## 1. Summary

Branch coverage measures whether each decision in the code (every `if`, loop and `try`/`except`) has been tested both ways, not just whether each line ran. A line can be executed while one side of its `if` is never tested, so branch coverage is a stricter measure than the statement coverage in the [Code Coverage Report](Code_Coverage_Report.md).

Overall, **442 of 510 branches (86.7%)** were taken during the test run. Every package is at 80% or above.

| Package | Branches | Missed | Branch coverage | Partly covered decisions | Statement coverage (for comparison) |
|---|---:|---:|---:|---:|---:|
| pps_agent | 94 | 14 | 85.1% | 14 | 94.2% |
| pps_analysis | 236 | 31 | 86.9% | 27 | 95.9% |
| pps_capture | 40 | 8 | 80.0% | 8 | 92.5% |
| pps_central | 140 | 15 | 89.3% | 11 | 95.3% |
| pps_contracts | 0 | 0 | n/a (no decisions) | 0 | 100.0% |
| **Total** | **510** | **68** | **86.7%** | **60** | **95.1%** |

The combined figure coverage.py shows (statements and branches together) is **93.4%**.

The SRS sets no target for branch coverage. NFR-04's 70% target is for statements; we use the same 70% as an informal bar for branches, and all packages pass it.

## 2. How it was measured

Branch coverage was switched on for the project in this sprint by adding `branch = true` under `[tool.coverage.run]` in `pyproject.toml`. From now on, every `pytest --cov` run, locally and in CI, records branches as well as statements.

| Item | Value |
|---|---|
| Code measured | Everything under `src/` (33 modules) |
| Code version | Final Sprint 3 code (branch `docs/sprint3-test-reports`, commit `95d6989`) |
| Tools | pytest 9.1.1, pytest-cov, coverage.py 7.16.2 |
| Environment | Windows 11, Python 3.12.3 |
| Command | `pytest --cov` |
| Test result | 313 passed, 10 skipped, 0 failed (same run as the Code Coverage Report) |

**Terms used:**
- **Branch:** one possible path out of a decision. An `if` with no `else` still has two branches: into the block, or past it.
- **Missed branch:** a path that no test took.
- **Partly covered decision:** a decision where at least one path was taken and at least one was not.

### Change since the first measurement (5 Nov)

| | 5 Nov | 16 Nov (final) |
|---|---:|---:|
| Branches | 494 | 510 |
| Branch coverage | 85.8% | 86.7% |
| Partly covered decisions | 62 | 60 |

The new anomaly detector adds 16 branches, all covered. The new login API tests cover the unknown-username decision in `auth.py`, which was missed before.

## 3. Branch coverage by module

Only modules that contain decisions are listed.

| Module | Branches | Missed | Branch coverage |
|---|---:|---:|---:|
| **pps_agent** | | | |
| `analysis.py` | 2 | 0 | 100.0% |
| `cli.py` | 26 | 4 | 84.6% |
| `importer.py` | 8 | 1 | 87.5% |
| `recorder.py` | 16 | 3 | 81.2% |
| `reporter.py` | 8 | 0 | 100.0% |
| `session_store.py` | 34 | 6 | 82.4% |
| **pps_analysis** | | | |
| `anomaly.py` | 16 | 0 | 100.0% |
| `ap_evidence.py` | 30 | 6 | 80.0% |
| `correlation.py` | 36 | 4 | 88.9% |
| `devices.py` | 64 | 15 | 76.6% |
| `session_analysis.py` | 8 | 0 | 100.0% |
| `traffic.py` | 58 | 4 | 93.1% |
| `zeek_runner.py` | 24 | 2 | 91.7% |
| **pps_capture** | | | |
| `ble.py` | 4 | 0 | 100.0% |
| `ethernet.py` | 8 | 1 | 87.5% |
| `wifi.py` | 28 | 7 | 75.0% |
| **pps_central** | | | |
| `agents.py` | 8 | 0 | 100.0% |
| `alerts.py` | 6 | 0 | 100.0% |
| `app.py` | 50 | 8 | 84.0% |
| `auth.py` | 22 | 3 | 86.4% |
| `capture_manager.py` | 12 | 2 | 83.3% |
| `export.py` | 16 | 1 | 93.8% |
| `main.py` | 8 | 1 | 87.5% |
| `reports.py` | 14 | 0 | 100.0% |
| `tls.py` | 4 | 0 | 100.0% |

17 modules have every statement and every branch covered. The two lowest are `wifi.py` (75.0%) and `devices.py` (76.6%).

## 4. Statement vs branch coverage

Branch coverage is about 8 points lower than statement coverage overall. That gap is expected: our tests mostly follow the normal path, and many `if` checks guard rare inputs whose "other side" is never triggered. Looking at the partly covered decisions, they fall into three groups.

**1. Defensive checks on input data (most of the gap).**
These skip bad or unusual data instead of crashing. The test fixtures only contain well-formed traffic, so the "skip" side never runs. Examples:
- `devices.py`: `if pkt.haslayer(Ether)`, `if mac and _is_mac(mac)` and `if time_val` are never false, because every fixture packet has an Ethernet header, a valid MAC and a timestamp. IPv6 packets and malformed BLE records are also absent from the fixtures.
- `ap_evidence.py`: the six `continue` statements that skip malformed 802.11 frames and information elements are never reached.
- `session_store.py`: the checks for a missing capture file, or a session folder whose name does not match, during pruning (`if fp.is_file()`, `if parent.is_dir() and parent.name == sid`).

**2. Platform and environment conditions.**
- `wifi.py`: the Linux branches for a missing `iw` tool or an adapter without monitor support. The Windows path is tested in the CI `wifi-windows` job.
- `recorder.py`: refusing to start when the system clock is coarser than 1 ms, and the "clock moved backwards" guard. Neither can happen on the machines we tested on.

**3. Error-handling paths in the API.**
- `app.py`: the catch-all `500` handlers around capture start/stop and BLE scans, and creating the bootstrap Admin at start-up (only taken when the environment variables are set).
- `auth.py`: creating a user with an empty username or password (only reachable through the Admin user-creation endpoint), a session cookie that matches no session (for example a forged one), and logging out without a cookie.

## 5. Recommendations

1. **Done in Sprint 3:** API tests for the `423 Locked` login response and login with an unknown username (`tests/unit/test_login_api.py`). These were the most important missing branches, because they are security behaviour (SEC-REQ-03).
2. **Add a malformed and an IPv6 capture to `tests/fixtures/`.** This one change would exercise most of the defensive branches in `devices.py`, `ap_evidence.py` and `traffic.py`.
3. **Leave the platform-only branches** (Linux `iw` errors, clock checks) to manual testing. Mocking them would mostly test the mocks.

## 6. Files and how to reproduce

| File | Contents |
|---|---|
| [`coverage_html/index.html`](coverage_html/index.html) | HTML report. In each file, yellow lines are partly covered decisions; hovering the marker on the right shows which path was never taken. |
| [`coverage_2026-11-16.xml`](coverage_2026-11-16.xml) | Cobertura XML with `branch-rate` per package and per file |

To reproduce:

```bash
pip install -e ".[dev]"
pytest --cov --cov-report=term-missing   # "BrPart" column = partly covered decisions
pytest --cov --cov-report=html           # open htmlcov/index.html
```
