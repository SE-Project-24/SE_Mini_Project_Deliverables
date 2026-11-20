# Deviations from the Submitted Documents

**Project:** Pocket Packet Sniffer (PPS)
**Baseline documents:** [SRS](SRS.md) v1.2, [Software Architecture and Design Specification](Software_Architecture_and_Design_Specification.md) v1.1, [Test Plan](Test_Plan.md) PPS-TP-01
**Status:** Final at the Sprint 2 freeze (30 Oct 2026), with post-freeze updates recorded under DEV-14 (31 Oct 2026) and the Sprint 3 update (16 Nov 2026).

This document lists every place where the implementation differs from what the SRS, SAD or Test Plan specified, with the reason for the change and its effect. Each entry links to the GitHub issue or pull request where the change was made.

## Summary

| ID | Area | Baseline | Type | Status |
|---|---|---|---|---|
| DEV-01 | Packaging | SAD 6.1 | Simplified | Accepted |
| DEV-02 | Central reads agent data directly | SAD 3.3, 3.4, D-01/D-02, A-10 | Interim shortcut | Partly resolved (#18) |
| DEV-03 | Capture controlled in-process by the central service | SAD 3.3 C-04, A-01; SAD 7 command flow | Interim shortcut | Open (limitation) |
| DEV-04 | PCAP import through the agent CLI, not a browser upload | SAD 7 import flow, SRS 4.1.2 | Reduced scope | Open |
| DEV-05 | Zeek only writes logs that have entries | SRS FR-07 | Clarification | Accepted |
| DEV-06 | Zeek deployment via Docker or native install, pinned to 9.0.0 | SAD A-06, G-07 | Implementation choice | Accepted |
| DEV-07 | Stock Zeek detectors added; demo alert uses SQL-injection detection | SRS 4.2 | Addition | Accepted |
| DEV-08 | Timestamps use `perf_counter` instead of `monotonic` | SRS FR-04 | Implementation choice | Accepted |
| DEV-09 | No CSRF token; strict same-site cookie instead | SAD 8.2 | Simplified | Accepted for single-origin deployment |
| DEV-10 | TLS uses a self-signed certificate by default | SRS SEC-REQ-02 | Implementation choice | Resolved (#19) |
| DEV-11 | Real-Zeek integration tests run in a separate CI job | Test Plan 8.1 | Test approach | Resolved (#21) |
| DEV-12 | Sprint 1 scope and ownership changes | Backlog plan | Planning | Recorded |
| DEV-13 | Agent API key issued directly, without a separate enrollment secret | SAD 4.4 | Simplified | Accepted |
| DEV-14 | Requirements not delivered by the Sprint 2 freeze | SRS 4, 5 | Not delivered | Recorded |
| DEV-15 | Anomaly detection runs per completed session, not on live traffic | SRS FR-09 | Simplified | Accepted |

## Details

### DEV-01: Single installable project instead of six packages

- **Baseline:** SAD 6.1 proposes six independently installable packages (`pps-contracts`, `pps-central`, `pps-ui`, `pps-agent`, `pps-capture`, `pps-analysis`).
- **Implemented:** One `pyproject.toml` that installs six separate Python packages under `src/` with the same names and boundaries (`pps_contracts`, `pps_central`, `pps_agent`, `pps_capture`, `pps_analysis`). The UI (`pps-ui`) is a static page served by the central service from `src/pps_central/static/` rather than a separate build.
- **Reason:** Six distributions add packaging and versioning overhead that a four-person, two-week project could not justify. The package boundaries and contracts from SAD 6.1 are kept, so they can be split later without code changes.
- **Impact:** NFR-04 coverage is still measured per package (`pytest --cov`). Packages cannot be installed on their own.
- **Reference:** #3 (PR #34)

### DEV-02: Central service reads the agent's local results directly

- **Baseline:** Agents keep their own metadata store (D-02) and send summaries through the Reporting Client and Outbox (A-10) to the central ingestion service, which stores them in the central metadata store (D-01). Databases are not shared.
- **Implemented:** For the single-host Sprint 1 setup, the central service reads the agent's `results/` directory directly: `sessions.db` for session metadata and each session's `analysis.json` for alerts. The location is configurable with `PPS_RESULTS_ROOT`.
- **Reason:** It delivered a working end-to-end flow (import, Zeek analysis, alerts on the dashboard) in Sprint 1, before agent registration and reporting existed.
- **Impact:** Works only when the agent and central service run on the same machine. Multi-agent monitoring (FR-19) requires the reporting path.
- **Update (#18):** Remote agents now report sessions and alerts over the authenticated `POST /api/v1/agent/reports` endpoint, stored centrally per agent (`reports.db`) and shown in one view with a per-agent filter. Reports are sent by `pps-agent report` (one-off or `--interval`) rather than a durable outbox with acknowledgements and retries (SAD A-10). The central service still also reads the results directory of an agent running on the same machine, so a local agent does not need to report to itself.
- **Reference:** #14 (PR #42), #15 (PR #44)

### DEV-03: Live capture controlled in-process by the central service

- **Baseline:** The browser asks the central API to start a session; the central service records a durable command; the agent polls for it, runs the capture and acknowledges (SAD 3.3 C-04 and A-01, SAD 7 sequence).
- **Implemented:** The central service starts and stops captures directly through `CaptureManager`, which uses the Ethernet capture adapter and session recorder on the same host.
- **Reason:** Same as DEV-02: there is no agent registry or command channel yet.
- **Impact:** Capture runs on the machine hosting the dashboard, and the central process needs packet-capture privileges (and Npcap on Windows). This conflicts with the SAD's "unprivileged central service" principle.
- **Plan:** Move capture control behind the agent command channel in Sprint 2 (#17, #18), or record as a limitation.
- **Reference:** #10 (PR #48), #12 (PR #46)

### DEV-04: PCAP import through the agent CLI

- **Baseline:** SAD 7 describes the operator uploading a capture from the browser, using a short-lived transfer grant delivered directly to the agent.
- **Implemented:** `pps-agent import <file>` on the monitoring host. The file is validated (extension and magic bytes), copied into a new completed session and analysed through the same pipeline as a live capture, as FR-06 requires.
- **Reason:** The transfer-grant design depends on agent registration and TLS, which are Sprint 2 work.
- **Impact:** FR-06 is met; the browser upload step of the user flow is not.
- **Reference:** #9 (PR #39)

### DEV-05: Zeek writes only the logs that have entries

- **Baseline:** FR-07: "generating at minimum `conn.log`, `dns.log`, `http.log`, and `notice.log`."
- **Implemented:** Zeek is run with its HTTP, DNS and notice analysers enabled for every session. Zeek itself only creates a log file when there is something to record, so a capture with no DNS traffic has no `dns.log`. Each session's `analysis.json` lists `missing_logs` instead of treating them as an error.
- **Reason:** This is Zeek's standard behaviour; writing empty files would add no information.
- **Impact:** FR-07 is interpreted as "these analysers always run". The integration tests check `conn.log`, `dns.log` and `http.log` against `http_dns.pcap`, and `notice.log` against `sql_injection.pcap`.
- **Reference:** #13 (PR #38)

### DEV-06: Zeek deployment

- **Baseline:** SAD 6.1 lists Zeek as an installed dependency of `pps-analysis`. G-07 asks the team to pin tool versions.
- **Implemented:** The runner uses a native `zeek` binary if one is installed, otherwise the official `zeek/zeek:9.0.0` Docker image, which runs with networking disabled and the capture mounted read-only. Logs are written as JSON, and checksum validation is disabled (`-C`).
- **Reason:** Zeek has no native Windows build, and all team laptops run Windows. Docker gives everyone the same pinned version. JSON logs are simpler to parse. Disabling checksums avoids dropping traffic captured with NIC checksum offloading.
- **Impact:** Analysis requires Docker Desktop (or WSL/Linux with Zeek) on the monitoring host. See [Zeek_Setup.md](Zeek_Setup.md).
- **Reference:** #6 (PR #37)

### DEV-07: Stock Zeek detectors and the demo alert

- **Baseline:** SRS 4.2 plans custom Zeek scripts for ARP spoofing and rogue APs (FR-08). No other detections were specified.
- **Implemented:** Every Zeek run also loads Zeek's bundled detectors for HTTP SQL injection and FTP/SSH brute forcing. Their notices become dashboard alerts. The Sprint 1 demo uses a synthetic SQL-injection capture (`tests/fixtures/sql_injection.pcap`).
- **Reason:** The Sprint 1 demo needed a reliable alert before the custom scripts (#21, Sprint 2) existed. Zeek 9 no longer ships the port-scan detector originally considered.
- **Impact:** Additional detections beyond the SRS. FR-08 remains planned for Sprint 2.
- **Reference:** #13 (PR #38)

### DEV-08: Timestamp clock source

- **Baseline:** FR-04: timestamp frames "using a monotonic clock accurate to within 1 millisecond."
- **Implemented:** Frame times use `time.perf_counter_ns()`, anchored to one UTC wall-clock reading taken when the session starts.
- **Reason:** On Windows, Python's `time.monotonic()` only ticks about every 15.6 ms, so it cannot meet the 1 ms requirement. `perf_counter` is also monotonic and has sub-microsecond resolution on Windows and Linux. The recorder refuses to start if the clock is coarser than 1 ms.
- **Impact:** FR-04 is met on all team platforms.
- **Reference:** #11 (PR #41), bug #43 (PR #47)

### DEV-09: CSRF protection

- **Baseline:** SAD 8.2: login returns a session cookie and a CSRF token; state-changing requests carry the token.
- **Implemented:** An `HttpOnly`, `SameSite=Strict` session cookie, with session tokens stored hashed. No separate CSRF token.
- **Reason:** Strict same-site cookies are not sent on cross-site requests, which blocks the CSRF attacks the token was meant to stop when the dashboard and API share one origin, as they do here.
- **Impact:** Protection depends on browser support for `SameSite`, and on the UI and API staying on one origin.
- **Reference:** #8 (PR #49)

### DEV-10: TLS with a self-signed certificate

- **Baseline:** SEC-REQ-02: all agent-to-dashboard and dashboard-to-browser traffic over TLS 1.2+, plain HTTP disabled by default.
- **Implemented:** `pps-central` serves HTTPS by default with a minimum of TLS 1.2 and binds to `127.0.0.1` unless `PPS_MGMT_HOST` says otherwise (SEC-REQ-04). Plain HTTP needs an explicit `PPS_ALLOW_HTTP=1` and prints a warning. The session cookie is `Secure` on HTTPS. Agents verify the server certificate; `pps-agent report --cafile` trusts a specific one.
- **Deviation:** Without a configured certificate (`PPS_TLS_CERT` / `PPS_TLS_KEY`), the service creates a self-signed certificate, so browsers warn on first visit and each agent must be given `cert.pem`. A certificate from a trusted authority avoids both.
- **Reference:** #19

### DEV-11: Real-Zeek integration tests are opt-in

- **Baseline:** Test Plan 8.1 places Zeek log generation (TC-04) under integration testing.
- **Implemented:** Unit tests replace Zeek with fakes and always run in CI. Integration tests that run real Zeek on the fixtures run only when `PPS_RUN_ZEEK_TESTS=1` is set, and were run locally against Zeek 9.0.0 for #6 and #13.
- **Reason:** Running real Zeek in CI means downloading a ~1 GB image on every pull request.
- **Impact:** CI does not catch a change that breaks against real Zeek. Anyone changing the analysis code should run them locally before merging.
- **Update (#21):** CI now has a `zeek-detections` job that pulls the pinned `zeek/zeek:9.0.0` image and runs the real-Zeek integration tests on every pull request. Locally they remain opt-in.
- **Reference:** #6, #13, #21

### DEV-12: Sprint planning changes

- The Dry Run task #6 (Zeek setup) moved into Sprint 1 and was reassigned.
- Sprint 1 and Sprint 2 issues were reassigned during sprint planning to balance workload: #6, #12, #13, #21, #22 (Sprint 1 planning) and #24, #26 (Sprint 2 planning).
- #23 (traffic filters, Sprint 2) was completed during Sprint 1.
- All nine Sprint 1 issues were completed, plus bug #43.

### DEV-13: Agent registration without an enrollment step

- **Baseline:** SAD 4.4: the Admin creates a pending agent and receives a one-use enrollment secret (10-minute expiry); the agent then enrolls over HTTPS and is issued its operational key. SAD 8.2 also lists key rotation.
- **Implemented:** `POST /api/v1/agents` (Admin only) creates the agent and returns its operational API key once. As in the SAD, the key is `pps_<key-id>.<secret>` with a 256-bit secret, only a SHA-256 digest is stored, and agents send it as `Authorization: Bearer <key>`. Unknown, malformed and revoked keys are rejected with `401`. Admins can revoke an agent; rotation means revoking and registering again.
- **Reason:** The enrollment exchange protects the key in transit between the Admin and the agent host. With one team operating every machine, the Admin copies the key to the agent directly; the extra exchange added complexity without a matching threat in this deployment.
- **Impact:** FR-18 and SEC-REQ-06 are met. The key must be copied to the agent host securely, and is visible once in the Admin's browser or terminal.
- **Reference:** #17

### DEV-14: Requirements not delivered by the Sprint 2 freeze

Delivered in Sprint 2 beyond the original plan: Wi-Fi monitor capture (FR-01, #27), BLE capture (FR-02, #28) and probable cross-interface correlation (FR-17, #29), which had been marked as stretch items.

Not delivered by the freeze on 30 Oct 2026:

| Requirement | Issue | Reason / effect |
|---|---|---|
| SEC-REQ-01: captures and Zeek logs encrypted at rest (AES-256) | #20 | Encrypting artifacts needs decryption in front of every Zeek run and every reader of capture files; the change was too wide to make safely in the final sprint. Captures and logs are stored unencrypted in the agent's results directory, protected only by file-system permissions. |
| FR-09: statistical anomaly detector | #22 | Not implemented. The alert model and dashboard already support a separate `anomaly` source, so it can be added without UI changes. |
| FR-15: export a session as one archive | #24 | Not implemented. |
| SEC-REQ-05: audit log | #25 | Not implemented. |
| FR-16: device inventory with OUI lookup | #26 | Not implemented as a separate inventory view. Vendor (OUI) lookup exists as part of cross-interface correlation (#29). |
| NFR-01/02/05/06/07: performance, reliability, resource and scalability runs | #31 | Test runs not carried out, so these NFRs are unverified. |
| NFR-03/08: usability study and cross-browser checks | #32 | Browser checks were started (PR #59) but not completed; the usability study with three first-time users was not run. |

**Delivered after the freeze (31 Oct 2026).** These were merged one day after the Sprint 2 freeze and are not part of the `v1.0` release:

| Requirement | Issue | What was delivered | Still missing |
|---|---|---|---|
| FR-15: export a session as one archive | #24 (PR #66) | `GET /api/v1/sessions/{id}/export` returns the capture, Zeek logs and a manifest as one ZIP; login required; dashboard Export action. | Sessions reported by remote agents cannot be exported centrally, since their captures stay on the agent (DEV-02). |
| SEC-REQ-05: audit log | #25 (PR #66) | Every export is recorded with user, time and archive size (`/api/v1/exports/audit`). | Session start/stop and configuration changes are not audited. |
| FR-16: device inventory with OUI lookup | #26 (PR #67) | `GET /api/v1/devices` lists unique MAC and BLE addresses from captures and BLE scans with OUI vendor names. | API only; no dashboard table. |
| NFR-08: cross-browser checks | #32 (PR #59) | Playwright checks at 360 to 1280 px for Chromium, Firefox and Edge. | The checks expect the dashboard without signing in, so they skip in CI; the usability study (NFR-03) was not run. |

**Sprint 3 update (2 to 16 Nov 2026).** Sprint 3 was the optional spill-over sprint in Part 3 of the deliverables:

| Requirement | Issue | Sprint 3 result |
|---|---|---|
| FR-09: statistical anomaly detector | #78 | Delivered, with the difference described in DEV-15. |
| NFR-07: 10 agents, refresh ≤ 10 s | #76, #75 | Met. Ten agents reporting every second; the dashboard refreshed every 5.0 s in a real browser. |
| NFR-08: browsers at 360 px and above | #77 | Met. The browser checks now sign in first, and pass in Chromium, Firefox and Edge; CI runs them on every pull request. |
| NFR-06: resource usage | #76 | Partly met: 113.5 MB idle and 5.5% of one core while replaying a capture. Live capture with Zeek was not measured. |
| NFR-03: usability study | #77 | Met. Three first-time users all completed the task within 5 minutes (19 Nov, `docs/reports/Usability_Test_Sheet.md`). |

Still not delivered at the end of Sprint 3: SEC-REQ-01 (encryption at rest), the rest of SEC-REQ-05 (auditing session start/stop and configuration changes), and the long-running measurements NFR-01, NFR-02 and NFR-05. The [System Validation Report](reports/System_Validation_Report.md) gives the result for every requirement.

The remaining open deviations are DEV-02 (partly resolved), DEV-03 and DEV-04, explained above.

### Security implementation update (working copy, 20 Nov 2026)

The following changes have been added to the current working copy after the original Sprint 3 validation report. They must not be treated as validated until the new tests are run on the target Windows environment:

- **SEC-REQ-01:** Added AES-256-GCM encryption for completed/imported PCAP/PCAPNG artifacts and Zeek `.log` files. Encrypted artifacts use `.enc`; application readers and session export decrypt them when needed. Configure `PPS_AT_REST_KEY` with a 32-byte hex key and set `PPS_REQUIRE_AT_REST_ENCRYPTION=1` to fail closed when the key is missing. Existing historical plaintext artifacts are not migrated automatically. See `docs/At_Rest_Encryption.md`.
- **SEC-REQ-05:** Added security audit events for capture start/stop, session export, user creation, agent registration and agent revocation. Admin-only retrieval is available at `GET /api/v1/audit/events`. The existing export-only audit endpoint remains for compatibility.
- **Verification status:** Tests were added, but the full suite has not yet run in the target Windows environment. Do not mark either requirement Met until the tests and a real application verification are successful.

### DEV-15: Anomaly detection per completed session

- **Baseline:** FR-09: "maintain a rolling statistical baseline (mean/standard deviation over a configurable window) per host and protocol, and raise a distinct anomaly entry when a live value deviates beyond a configurable threshold (default 3 standard deviations)."
- **Implemented:** After Zeek, every completed or imported session is checked. Packets are counted per sending host and protocol in 10-second intervals, and each interval is compared with the mean and standard deviation of the previous 30 intervals for that host and protocol. More than 3 standard deviations above the mean raises a `PPS::Traffic_Spike` alert with source `anomaly`. Interval size, window and threshold are configurable (`PPS_ANOMALY_BUCKET_SECONDS`, `PPS_ANOMALY_WINDOW`, `PPS_ANOMALY_THRESHOLD`).
- **Differences:** The check runs when a session ends, not while the capture is still running, and the baseline is built within each session rather than carried over between sessions. The standard deviation is treated as at least one packet per interval, so a perfectly steady host is not flagged for a single extra packet.
- **Reason:** SAD 6.1 plans a long-lived anomaly instance fed with live metric buckets. Zeek analysis in PPS already runs once per completed session, so running the anomaly check at the same point reused that pipeline and could be built and tested within Sprint 3. A live version would need a separate always-running process on the agent.
- **Impact:** A spike is reported when its session finishes, so during a long live capture it is not reported straight away.
- **Reference:** #78
