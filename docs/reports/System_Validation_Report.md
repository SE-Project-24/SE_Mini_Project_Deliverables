# System Validation Report

**Project:** Pocket Packet Sniffer (PPS)
**Prepared by:** Akshat Sharma
**Date:** 16 Nov 2026
**Issue:** #75 (Sprint 3)
**Validated against:** SRS v1.2, Test Plan PPS-TP-01 (updated in Sprint 3, #72)

## 1. Purpose

This report checks the finished system against every requirement in the SRS: 20 functional requirements (FR), 8 non-functional requirements (NFR) and 6 security requirements (SEC-REQ). For each one it gives the test cases from the Test Plan, the evidence, and a result.

Results use four values:

| Result | Meaning |
|---|---|
| **Met** | The requirement is shown to hold by tests, measurement or demonstration |
| **Partly met** | Some of the requirement is shown to hold; the rest is untested or not built |
| **Not met** | Tested or reviewed, and the requirement does not hold |
| **Not tested** | No test was carried out |

## 2. Summary

| Category | Total | Met | Partly met | Not met | Not tested |
|---|---:|---:|---:|---:|---:|
| Functional (FR-01 to FR-20) | 20 | 18 | 2 | 0 | 0 |
| Non-functional (NFR-01 to NFR-08) | 8 | 4 | 1 | 0 | 3 |
| Security (SEC-REQ-01 to SEC-REQ-06) | 6 | 4 | 1 | 1 | 0 |
| **Total** | **34** | **26** | **4** | **1** | **3** |

**All 20 functional requirements are implemented**, 18 of them fully validated. The one requirement **not met** is SEC-REQ-01 (encryption at rest), which was not built. The three untested requirements are the long-running performance and reliability measurements (NFR-01, NFR-02, NFR-05). The usability study (NFR-03) was run on 19 Nov and met.

## 3. Test environment

| Item | Value |
|---|---|
| Code version | Final Sprint 3 code: `main` after #79 to #83 (#79 coverage, #81 browser checks, #82 anomaly detector, login API tests in #83). Resource figures for NFR-06 come from #80 (issue #76) |
| Test machine | Windows 11 laptop, Python 3.12.3 |
| Automated tests | pytest 9.1.1: **313 passed, 10 skipped, 0 failed** (details in the Unit Test Report, #73) |
| Zeek | 9.0.0 (Docker image `zeek/zeek:9.0.0`). Real-Zeek tests run in the CI `zeek-detections` job on every pull request; last full local run 31 Oct 2026 (294 passed, 0 failed) |
| Browsers | Chromium 156, Firefox 157, Microsoft Edge 157 (Playwright 1.64.1) |
| CI | GitHub Actions on every pull request: `test` (Ubuntu, with 70% coverage gate per package), `zeek-detections`, `wifi-windows`, `ble-windows`, `browser-checks` (Chromium, Firefox, Edge) |
| Demonstrations | [`demos/sprint1.mp4`](../../demos/sprint1.mp4) (v0.1, Sprint 1), [`demos/sprint2.mp4`](../../demos/sprint2.mp4) (v1.0, two agents over HTTPS) |

Live packet capture on a real network interface needs administrator rights and Npcap, and Wi-Fi monitor mode needs a supporting adapter. These were not available during validation, so live capture was validated through automated tests with the capture adapters faked, and through PCAP import, which uses the same analysis pipeline (FR-06).

## 4. Functional requirements

| ID | Requirement (short) | Test cases | Evidence | Result |
|---|---|---|---|---|
| FR-01 | Capture 802.11 frames in monitor mode where supported | TC-01, TC-11 | `test_wifi_capture` (16 tests, also CI `wifi-windows`): capability checks, clear errors, Radiotap PCAPNG recording | **Partly met**: built and unit tested; live monitor capture not run (no supporting adapter) |
| FR-02 | Capture BLE advertisements and scan responses | TC-12 | `test_ble_capture` (11 tests, also CI `ble-windows`) | **Met** |
| FR-03 | Ethernet capture in promiscuous mode | TC-01 | `test_ethernet_adapter`, `test_capture_manager`; clear 403 when privileges are missing | **Partly met**: live capture on a real interface not run (needs administrator rights) |
| FR-04 | Timestamp each frame with a monotonic clock, within 1 ms | TC-02 | `test_session_recorder` (11 tests): `perf_counter` clock, refuses to start if coarser than 1 ms | **Met** (see DEV-08) |
| FR-05 | One PCAPNG file per session | TC-02 | `test_session_recorder`, `test_capture_manager` | **Met** |
| FR-06 | Import PCAP/PCAPNG through the same pipeline | TC-03 | `test_pcap_import` (12 tests); both demo videos | **Met** (via the agent CLI, see DEV-04) |
| FR-07 | Run Zeek; at least conn, dns, http and notice logs | TC-04 | Real-Zeek `test_zeek_fixtures`; `test_session_analysis` | **Met** (logs are only written when they have entries, see DEV-05) |
| FR-08 | Custom Zeek scripts for ARP spoofing and rogue/evil-twin APs | TC-13 | Real-Zeek `test_zeek_fixtures`: both attacks detected, benign ARP and approved APs not flagged; `demos/sprint2.mp4` | **Met** |
| FR-09 | Rolling mean/std baseline per host and protocol; alert beyond threshold (default 3σ) | TC-18 | `test_anomaly` (16 tests); `traffic_spike.pcap` raises exactly one `PPS::Traffic_Spike` alert | **Met**, analysed per completed session rather than live (see DEV-15) |
| FR-10 | Dashboard alert for every Zeek notice and anomaly, labelled by source and agent | TC-05 | `test_dashboard_alerts`, `test_tc05_dashboard_alerts`; both demo videos | **Met** |
| FR-11 | Dashboard refreshes at least every 5 s | TC-06, NTC-06 | Browser measurement: refresh every 4.96 to 5.02 s, mean 5.00 s (12 refreshes in 60 s) | **Met** |
| FR-12 | Start/stop capture on any interface independently | TC-01, TC-02 | `test_issue12_interface_controls`, `test_capture_manager` | **Met** (controls tested; live capture see FR-03) |
| FR-13 | Keep metadata for at least the last 50 sessions per agent | TC-03 | `test_session_store` (10 tests) | **Met** |
| FR-14 | Filter traffic by protocol, address, time range and agent | TC-07 | `test_traffic`, `test_tc07_traffic_filter` | **Met** |
| FR-15 | Export a session (PCAPNG and logs) as one archive | TC-08 | `test_session_export` (14 tests), `test_tc08_session_export` | **Met** (local sessions only, see DEV-14) |
| FR-16 | List unique devices with OUI manufacturer lookup | TC-14 | `test_devices` (26 tests) | **Met** (through the API; no dashboard table) |
| FR-17 | Probable cross-interface correlation, clearly labelled | TC-15 | `test_correlation` (21 tests) | **Met** |
| FR-18 | Admin registers an agent and receives a unique credential | TC-09 | `test_agent_registration` (18 tests); `demos/sprint2.mp4` | **Met** (see DEV-13) |
| FR-19 | Unified view of all agents, with drill-down into one | TC-09, TC-16, NTC-06 | `test_multi_agent` (20 tests); two agents in `demos/sprint2.mp4`; ten agents in the NTC-06 measurement | **Met** |
| FR-20 | Authentication before capture control, configuration or export | TC-10 | `test_auth_issue8`, `test_login_api`, `test_tc10_template`; all protected endpoints return 401 without a session | **Met** |

## 5. Non-functional requirements

| ID | Requirement (target) | Test case | Measured / observed | Result |
|---|---|---|---|---|
| NFR-01 | 50 Mbps for 10 minutes with ≤ 1% frame loss | NTC-01 | Not measured: needs live capture with administrator rights and a traffic generator | **Not tested** |
| NFR-02 | 8 hours of capture within a 64 GB budget | NTC-02 | Not measured | **Not tested** |
| NFR-03 | 2 of 3 first-time users get a session running within 5 minutes | NTC-03 | Three first-time users on 19 Nov; all completed the task within 5 minutes (2:50, 4:20, 3:39) ([Usability_Test_Sheet.md](Usability_Test_Sheet.md), #77) | **Met** |
| NFR-04 | ≥ 70% statement coverage per component | Unit tests | Statement 95.1% overall; every package 92.5% to 100% ([Code_Coverage_Report.md](Code_Coverage_Report.md)); enforced in CI | **Met** |
| NFR-05 | Run unattended for 4 hours | NTC-04 | Not measured | **Not tested** |
| NFR-06 | ≤ 500 MB RAM idle, ≤ 1 core under typical load | NTC-05 | 113.5 MB peak idle; 5.5% mean / 17% peak of one core while replaying a capture through the recorder (measured by Aiman in #76, `docs/Resource_Scalability.md`) | **Partly met**: within target for the replay workload; live capture with Zeek not measured |
| NFR-07 | 10 agents; dashboard refresh ≤ 10 s | NTC-06 | 10 agents reporting every second, all shown online; visible refresh max 5.02 s in Chromium ([raw result](../measurements/ntc06_browser_refresh.json)); API round with 10 agents ≤ 0.026 s | **Met** |
| NFR-08 | Core functions work in Chrome, Firefox and Edge at ≥ 360 px | NTC-07 | 8 checks per browser (sign-in, every section at 360/390/768/1280 px with no sideways scroll, refresh, sign-out) pass in all three | **Met** |

## 6. Security requirements

| ID | Requirement (short) | Test cases | Evidence | Result |
|---|---|---|---|---|
| SEC-REQ-01 | PCAPs and Zeek logs encrypted at rest (AES-256) | STC-01 | Not implemented; files are protected only by file-system permissions (DEV-14) | **Not met** |
| SEC-REQ-02 | All traffic over TLS 1.2+, plain HTTP off by default | STC-02 | `test_tls` (12 tests) against a real HTTPS server: TLS 1.2/1.3 negotiated, untrusted certificate rejected, agents report over HTTPS, `Secure` cookie | **Met** (self-signed certificate by default, see DEV-10) |
| SEC-REQ-03 | Login with Argon2 before protected actions; 15-minute lockout after 5 failures | STC-03, TC-10 | `test_auth_issue8` (Argon2id, lockout and unlock), `test_login_api` (423 on a locked account, unknown user gives the same 401 as a wrong password) | **Met** |
| SEC-REQ-04 | Management API bound only to a configured address | STC-06 | `test_tls`: binds to 127.0.0.1 or `PPS_MGMT_HOST` only | **Met** |
| SEC-REQ-05 | Audit log of session start/stop, exports and config changes | STC-04 | `test_session_export`: every export logged with user, time and size; audit log readable by Admins only (#71) | **Partly met**: exports only; start/stop and config changes not logged |
| SEC-REQ-06 | Per-agent credentials; reject unregistered agents | STC-05, STC-07, TC-09 | `test_agent_registration`, `test_multi_agent`: unknown/revoked keys get 401 before the body is read; an agent cannot report as another agent | **Met** |

## 7. End-to-end checks

Besides the per-requirement tests, three end-to-end runs were done on the real product:

1. **Sprint 1 demo** ([`demos/sprint1.mp4`](../../demos/sprint1.mp4)): sign in, import `sql_injection.pcap`, real Zeek analysis, and the two SQL-injection alerts appearing on the dashboard within 5 seconds.
2. **Sprint 2 demo** ([`demos/sprint2.mp4`](../../demos/sprint2.mp4), v1.0): HTTPS sign-in; a second agent imports ARP-spoofing and evil-twin captures, the custom Zeek scripts flag both, the agent reports over HTTPS with its API key, and the dashboard shows both agents with per-agent drill-down.
3. **Ten-agent browser run** (16 Nov, `scripts/measure_browser_refresh.py`): ten separately registered agents reporting every second to one central service, a signed-in Chromium dashboard, refresh timed for 60 seconds. All ten agents stayed online.

## 8. Defects and issues found during validation

| Found in | Problem | Status |
|---|---|---|
| Coverage review (#74) | No API test for the `423 Locked` response or login with an unknown username | Fixed: tests added (`test_login_api.py`) |
| Browser checks (#77) | The old browser tests looked for the dashboard without signing in, so they could never pass | Fixed: rewritten; pass in all three browsers |
| Sprint 2 (#59) | A merge replaced the CI workflow file, so CI stopped running | Fixed in #68 |
| Sprint 2 (#54) | Dashboard showed `?` instead of `·`, `→` and `—` after a file was re-saved | Fixed in #54 |
| Sprint 2 (#43) | Session recorder refused to start on Windows (clock resolution check) | Fixed in #47 |

No open defects are known in the delivered features. The limitations are listed in [`docs/Deviations.md`](../Deviations.md).

## 9. Conclusion

The system is validated for its core purpose: capturing or importing traffic, analysing it with Zeek, the custom detections and the anomaly detector, and showing alerts from several agents on one secured dashboard. All 20 functional requirements are implemented, with 18 fully validated; the other two (FR-01 Wi-Fi monitor mode and FR-03 Ethernet capture) are built and unit tested, but live capture needs hardware or administrator rights we did not have during testing.

Not met or not tested:

- **SEC-REQ-01**, encryption at rest, was not built.
- **NFR-01, NFR-02 and NFR-05** need long live-capture runs and were not carried out.
- **NFR-03** is ready to run as soon as three first-time users are available; the result will be added to this report and the Test Plan.

## 10. Post-validation security implementation update (20 Nov 2026)

The results above describe the code version validated on 16 Nov 2026. A subsequent working-copy update adds:

- AES-256-GCM encryption for completed/imported capture artifacts and Zeek logs, configured with `PPS_AT_REST_KEY`; see [At-Rest Encryption](../At_Rest_Encryption.md).
- Additional Admin-only audit events for capture start/stop and user/agent configuration changes, exposed through `GET /api/v1/audit/events`.

These changes have not yet been verified by the full test suite on the target Windows environment. SEC-REQ-01 remains **partly addressed**, not Met: active capture/analysis and temporary processing files can exist in plaintext, and historical artifacts need migration. SEC-REQ-05 implementation has been extended, but its new tests and live endpoint behaviour still require target-environment verification. The summary figures in Sections 2–9 remain the historical 16 Nov validation results and must not be interpreted as test results for this later working copy.
- **NFR-03** was tested after the first version of this report (19 Nov) and is met. Usability findings for future work: explain the self-signed certificate warning, accept paths with spaces more gracefully in the import command, and show on the dashboard when an import has finished.
