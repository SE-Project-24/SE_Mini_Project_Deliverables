# Code Coverage Report

**Project:** Pocket Packet Sniffer (PPS)
**Prepared by:** Akshat Sharma
**Date:** 16 Nov 2026 (first version 5 Nov 2026, re-measured on the final Sprint 3 code)
**Issue:** #74 (Sprint 3)
**Requirement:** NFR-04: each major component has unit tests covering at least 70% of its statements

## 1. Summary

All five packages are above the 70% statement coverage required by NFR-04. Overall statement coverage is **95.1%** (1961 of 2063 statements executed).

| Package | Statements | Missed | Statement coverage | NFR-04 (≥ 70%) |
|---|---:|---:|---:|---|
| pps_agent | 397 | 23 | 94.2% | Met |
| pps_analysis | 660 | 27 | 95.9% | Met |
| pps_capture | 212 | 16 | 92.5% | Met |
| pps_central | 771 | 36 | 95.3% | Met |
| pps_contracts | 23 | 0 | 100.0% | Met |
| **Total** | **2063** | **102** | **95.1%** | |

Branch coverage for the same run is reported separately in [Branch_Coverage_Report.md](Branch_Coverage_Report.md).

## 2. How the coverage was measured

| Item | Value |
|---|---|
| Code measured | Everything under `src/` (33 modules in 5 packages); tests are not counted |
| Code version | Final Sprint 3 code: `main` (`417501a`) with #74, #77, #78, #80 and the new login API tests merged in (branch `docs/sprint3-test-reports`, commit `95d6989`) |
| Tools | pytest 9.1.1, pytest-cov, coverage.py 7.16.2 |
| Environment | Windows 11, Python 3.12.3 |
| Command | `pytest --cov` (settings in `pyproject.toml`: `source = ["src"]`, `branch = true`) |
| Test result | 313 passed, 10 skipped, 0 failed |

The 10 skipped tests were:

- 9 real-Zeek integration tests, which only run with `PPS_RUN_ZEEK_TESTS=1` and Docker. CI runs them in its separate `zeek-detections` job on every pull request.
- 1 Ethernet test that needs an unprivileged Linux user.

So the numbers above do not include the code paths that only run with real Zeek. They are slightly lower than a run with Zeek enabled, which is the safer way round.

The per-package check is also enforced automatically: the CI `test` job runs `coverage report --include="src/<package>/*" --fail-under=70` for each package, so a pull request that drops any package below 70% fails.

### Change since the first measurement (5 Nov)

| | 5 Nov (`417501a`) | 16 Nov (final) |
|---|---:|---:|
| Tests passed | 286 | 313 |
| Statements | 2006 | 2063 |
| Statement coverage | 94.4% | 95.1% |

The new statements are mostly the anomaly detector (#78, 100% covered). `pps_central` went from 93.9% to 95.3% because the login tests added in Sprint 3 exercise the lockout and unknown-user paths through the API.

## 3. Coverage by module

| Module | Statements | Missed | Coverage |
|---|---:|---:|---:|
| **pps_agent** | | | |
| `__init__.py` | 1 | 0 | 100.0% |
| `analysis.py` | 8 | 0 | 100.0% |
| `cli.py` | 109 | 14 | 87.2% |
| `importer.py` | 41 | 1 | 97.6% |
| `recorder.py` | 75 | 6 | 92.0% |
| `reporter.py` | 40 | 0 | 100.0% |
| `session.py` | 23 | 0 | 100.0% |
| `session_store.py` | 100 | 2 | 98.0% |
| **pps_analysis** | | | |
| `__init__.py` | 3 | 0 | 100.0% |
| `anomaly.py` | 48 | 0 | 100.0% |
| `ap_evidence.py` | 50 | 6 | 88.0% |
| `correlation.py` | 106 | 2 | 98.1% |
| `devices.py` | 145 | 15 | 89.7% |
| `session_analysis.py` | 77 | 0 | 100.0% |
| `traffic.py` | 144 | 3 | 97.9% |
| `zeek_runner.py` | 87 | 1 | 98.9% |
| **pps_capture** | | | |
| `__init__.py` | 3 | 0 | 100.0% |
| `base.py` | 10 | 0 | 100.0% |
| `ble.py` | 43 | 0 | 100.0% |
| `ethernet.py` | 59 | 0 | 100.0% |
| `wifi.py` | 97 | 16 | 83.5% |
| **pps_central** | | | |
| `__init__.py` | 1 | 0 | 100.0% |
| `agents.py` | 60 | 0 | 100.0% |
| `alerts.py` | 16 | 0 | 100.0% |
| `app.py` | 360 | 25 | 93.1% |
| `auth.py` | 87 | 2 | 97.7% |
| `capture_manager.py` | 78 | 8 | 89.7% |
| `export.py` | 62 | 0 | 100.0% |
| `main.py` | 22 | 1 | 95.5% |
| `reports.py` | 53 | 0 | 100.0% |
| `tls.py` | 32 | 0 | 100.0% |
| **pps_contracts** | | | |
| `__init__.py` | 1 | 0 | 100.0% |
| `alerts.py` | 22 | 0 | 100.0% |

19 of the 33 modules have every statement covered. No module is below 83%.

## 4. What is not covered, and why

We went through the missed lines in every module below 92%. Most of them are error handling for situations that are hard to create in a unit test on a normal laptop.

| Module | Missed code | Reason |
|---|---|---|
| `pps_capture/wifi.py` (83.5%) | Error messages when `iw` is missing or fails on Linux, when the Npcap handle cannot be opened, and the permission-error path when starting monitor mode | These depend on the operating system and the Wi-Fi driver. The Windows logic is tested in the CI `wifi-windows` job with mocks; the Linux error branches would need a Linux machine without a monitor-capable adapter. |
| `pps_agent/cli.py` (87.2%) | The `wifi` command, the `report --interval` loop and the BLE error message | The `--interval` loop runs until Ctrl+C, so it is not unit tested. The functions it calls are tested directly, and the loop itself was used in the 10-agent measurement (`scripts/measure_browser_refresh.py`). |
| `pps_analysis/ap_evidence.py` (88.0%) | Skipping malformed 802.11 frames and information elements | The test captures only contain well-formed frames. |
| `pps_analysis/devices.py` (89.7%) | IPv6 address extraction, unreadable capture files and malformed BLE records | Only IPv4 and valid BLE fixtures are used in the tests. |
| `pps_central/capture_manager.py` (89.7%) | Failures from the capture adapter while starting or stopping | Would need a capture adapter that fails at the right moment. |

**Gaps fixed in Sprint 3.** The first version of this report found two untested security paths: the `423 Locked` login response, and login with an unknown username. Both are now tested through the API in `tests/unit/test_login_api.py`, which raised `auth.py` from 92.0% to 97.7%.

## 5. Conclusion

NFR-04 is **met**. Every package is at least 92% statement covered, well above the 70% target, and CI blocks any change that drops a package below 70%. The remaining uncovered code is mainly platform-specific and error-handling paths.

## 6. Files and how to reproduce

| File | Contents |
|---|---|
| [`coverage_html/index.html`](coverage_html/index.html) | Line-by-line HTML report (open in a browser). Missed lines are red, partly covered branches are yellow. |
| [`coverage_2026-11-16.xml`](coverage_2026-11-16.xml) | Cobertura XML from the same run |

To reproduce, from the project folder:

```bash
pip install -e ".[dev]"
pytest --cov --cov-report=term-missing --cov-report=html
# per package, as CI does:
coverage report --include="src/pps_central/*" --fail-under=70
```
