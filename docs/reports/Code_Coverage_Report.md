# Code Coverage Report

**Project:** Pocket Packet Sniffer (PPS)
**Prepared by:** Akshat Sharma
**Date:** 5 Nov 2026
**Issue:** #74 (Sprint 3)
**Requirement:** NFR-04: each major component has unit tests covering at least 70% of its statements

## 1. Summary

All five packages are above the 70% statement coverage required by NFR-04. Overall statement coverage is **94.4%** (1893 of 2006 statements executed).

| Package | Statements | Missed | Statement coverage | NFR-04 (≥ 70%) |
|---|---:|---:|---:|---|
| pps_agent | 397 | 23 | 94.2% | Met |
| pps_analysis | 603 | 27 | 95.5% | Met |
| pps_capture | 212 | 16 | 92.5% | Met |
| pps_central | 771 | 47 | 93.9% | Met |
| pps_contracts | 23 | 0 | 100.0% | Met |
| **Total** | **2006** | **113** | **94.4%** | |

Branch coverage for the same run is reported separately in [Branch_Coverage_Report.md](Branch_Coverage_Report.md).

## 2. How the coverage was measured

| Item | Value |
|---|---|
| Code measured | Everything under `src/` (32 modules in 5 packages); tests are not counted |
| Code version | `main` at commit `417501a` (release v1.1 plus #71) |
| Tools | pytest 9.1.1, pytest-cov, coverage.py 7.16.2 |
| Environment | Windows 11, Python 3.12.3 |
| Command | `pytest --cov` (coverage settings in `pyproject.toml`: `source = ["src"]`, `branch = true`) |
| Test result | 286 passed, 14 skipped, 0 failed |

The run used the same tests as the CI `test` job. The 14 skipped tests were:

- 8 real-Zeek integration tests, which only run with `PPS_RUN_ZEEK_TESTS=1` and Docker. CI runs them in its separate `zeek-detections` job.
- 5 browser checks for NTC-07, which need a running dashboard (tracked in #77).
- 1 Ethernet test that needs an unprivileged Linux user.

Because the real-Zeek tests are skipped here, the numbers above are slightly lower than a run with Zeek enabled. This is deliberate, so that the report matches what CI enforces on every pull request.

The per-package check is also enforced automatically: the CI `test` job runs `coverage report --include="src/<package>/*" --fail-under=70` for each package, so a pull request that drops any package below 70% fails.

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
| `ap_evidence.py` | 50 | 6 | 88.0% |
| `correlation.py` | 106 | 2 | 98.1% |
| `devices.py` | 145 | 15 | 89.7% |
| `session_analysis.py` | 68 | 0 | 100.0% |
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
| `app.py` | 360 | 31 | 91.4% |
| `auth.py` | 87 | 7 | 92.0% |
| `capture_manager.py` | 78 | 8 | 89.7% |
| `export.py` | 62 | 0 | 100.0% |
| `main.py` | 22 | 1 | 95.5% |
| `reports.py` | 53 | 0 | 100.0% |
| `tls.py` | 32 | 0 | 100.0% |
| **pps_contracts** | | | |
| `__init__.py` | 1 | 0 | 100.0% |
| `alerts.py` | 22 | 0 | 100.0% |

18 of the 32 modules have every statement covered. No module is below 83%.

## 4. What is not covered, and why

We went through the missed lines in every module below 92%. Most of them are error handling for situations that are hard to create in a unit test on a normal laptop.

| Module | Missed code | Reason |
|---|---|---|
| `pps_capture/wifi.py` (83.5%) | Error messages when `iw` is missing or fails on Linux, when the Npcap handle cannot be opened, and the permission-error path when starting monitor mode | These depend on the operating system and the Wi-Fi driver. The Windows logic is tested in the CI `wifi-windows` job with mocks; the Linux error branches would need a Linux machine without a monitor-capable adapter. |
| `pps_agent/cli.py` (87.2%) | The `wifi` command, the `report --interval` loop and the BLE error message | The `--interval` loop runs until Ctrl+C, so it is not unit tested. The functions it calls are tested directly. |
| `pps_analysis/ap_evidence.py` (88.0%) | Skipping malformed 802.11 frames and information elements | The test captures only contain well-formed frames. |
| `pps_analysis/devices.py` (89.7%) | IPv6 address extraction, unreadable capture files and malformed BLE records | Only IPv4 and valid BLE fixtures are used in the tests. |
| `pps_central/capture_manager.py` (89.7%) | Failures from the capture adapter while starting or stopping | Would need a capture adapter that fails at the right moment. |
| `pps_central/app.py` (91.4%) | The `423 Locked` response on login, catch-all `500` handlers, and the start-up path that creates the bootstrap Admin account | See below. |
| `pps_central/auth.py` (92.0%) | Empty username/password, and the dummy password check used when a username does not exist | See below. |

**Gaps worth fixing.** Two of these are security behaviour rather than error handling:

1. **The `423 Locked` login response.** Lockout itself is tested in `test_auth_issue8.py` at the `AuthManager` level, but no test calls `POST /api/v1/auth/login` on a locked account and checks the HTTP response.
2. **Login with an unknown username.** `auth.py` checks a dummy password hash in this case so that a wrong username takes as long as a wrong password. No test exercises it.

Both are small tests to add, and are noted for the Test Case Document update (#72).

## 5. Conclusion

NFR-04 is **met**. Every package is at least 92% statement covered, well above the 70% target, and CI blocks any change that drops a package below 70%. The remaining uncovered code is mainly platform-specific and error-handling paths; the two login-related gaps above should get tests.

## 6. Files and how to reproduce

| File | Contents |
|---|---|
| [`coverage_html/index.html`](coverage_html/index.html) | Line-by-line HTML report (open in a browser). Missed lines are red, partly covered branches are yellow. |
| [`coverage_2026-11-05.xml`](coverage_2026-11-05.xml) | Cobertura XML from the same run |

To reproduce, from the project folder:

```bash
pip install -e ".[dev]"
pytest --cov --cov-report=term-missing --cov-report=html
# per package, as CI does:
coverage report --include="src/pps_central/*" --fail-under=70
```
