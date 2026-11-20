# Software Test Plan
## Pocket Packet Sniffer (PPS)

**Project:** Software Engineering Mini Project - Project 24  
**Project Title:** Pocket Packet Sniffer (PPS)  
**Document:** Software Test Plan  
**Version:** 1.4  
**Prepared by:** Samhitha Alluru  
**Team:** Samhitha,Akshat Sharma, Aiman Nawab, Akshay V 
**Date:** 27 September 2026 (last updated 19 November 2026)

## Revision History

| Name | Date | Reason For Changes | Version | Reference |
|---|---|---|---|---|
| Samhitha Alluru | 27-Sep-2026 | Initial test plan: 23 test cases, security validation (5.1), traceability | 1.0 | commit `aab0987` |
| Samhitha Alluru | 22-Oct-2026 | Sprint 1 test evidence and automated test cases | 1.1 | PR #40 |
| Akshat Sharma | 31-Oct-2026 | Results after the Sprint 2 freeze; execution summary | 1.2 | PR #70 |
| Samhitha Alluru | 17-Nov-2026 | Added TC-11 to TC-17 for features built in Sprints 1 and 2 | 1.3 | PR #84 |
| Akshat Sharma | 19-Nov-2026 | Sprint 3 results; TC-18 and STC-07; NTC-05 and NTC-06 measurements (PR #80, Aiman Nawab); remaining tasks and approvals updated | 1.4 | PR #86, #80 and this update |

---

# 1. Test Plan Identifier

**Test Plan ID:** PPS-TP-01  
**Test Plan Version:** 1.0  
**Testing Level:** System / Integration Testing  
**Project:** Pocket Packet Sniffer (PPS)

This test plan defines the testing activities for the Pocket Packet Sniffer software. It covers the main functional requirements, non-functional requirements and security requirements given in the Software Requirements Specification (SRS).

The test plan will be updated if there are major changes to the requirements or system.

---

# 2. References

The following documents are used as references for this test plan:

1. Pocket Packet Sniffer Software Requirements Specification (SRS), Version 1.0.
2. Software Engineering Mini-Project Deliverables Part-1.
3. IEEE 829 Test Plan format/reference.
4. Project source code and test data maintained in the project repository.
5. Zeek documentation and related configuration used by the project.

The SRS is the main reference for deciding what requirements have to be tested.

---

# 3. Introduction

## 3.1 Purpose

The purpose of this test plan is to describe how the Pocket Packet Sniffer system will be tested. The testing will check whether the system performs the functions mentioned in the SRS and whether important non-functional and security requirements are satisfied.

The testing will mainly focus on packet capture, PCAP/PCAPNG processing, Zeek analysis, anomaly detection, dashboard functions, filtering, exporting, multiple agents and authentication.

## 3.2 Scope

The testing covers the following areas:

- Wi-Fi packet capture where monitor mode is available.
- BLE advertisement and scan-response capture.
- Ethernet packet capture.
- Packet timestamping.
- PCAPNG session storage.
- PCAP/PCAPNG file import.
- Zeek analysis and custom detection scripts.
- Statistical anomaly detection.
- Dashboard alerts and refresh.
- Session start and stop.
- Session history.
- Filtering, search and export.
- Device inventory and correlation.
- Multi-agent monitoring.
- Authentication and access control.
- Performance, reliability, usability, scalability and compatibility.
- Security requirements such as encryption, TLS, login protection, audit logging and agent authentication.

## 3.3 Out of Scope

The following are outside the scope of this test plan:

- Packet injection.
- Wi-Fi key cracking.
- A public cloud-hosted dashboard.
- Development of dedicated hardware.
- Testing networks for which the team does not have permission.
- Features that are not part of the current PPS release.

The SRS states that PPS is intended for authorized network monitoring and that packet injection and Wi-Fi key cracking are outside the project scope.

## 3.4 Test Objectives

The main objectives are:

1. Verify that the main PPS functions work as specified in the SRS.
2. Verify that captured data is stored correctly.
3. Verify that imported PCAP files go through the required analysis pipeline.
4. Verify that Zeek logs and alerts are generated correctly.
5. Verify that the dashboard displays the required information.
6. Verify important non-functional requirements using measurable limits.
7. Verify security controls before protected operations are allowed.
8. Identify and record defects found during testing.
9. Maintain traceability between test cases and SRS requirements.

---

# 4. Test Items

The following items will be tested:

| Test Item | Description |
|---|---|
| Capture Agent | Captures traffic from supported interfaces |
| PCAP/PCAPNG Handling | Stores and imports packet capture files |
| Zeek Analysis | Processes completed sessions and generates logs |
| Custom Detection | Detects ARP spoofing and rogue/evil-twin AP cases |
| Anomaly Detection | Detects traffic values outside the configured threshold |
| Dashboard | Displays live statistics, sessions and alerts |
| Session Control | Starts and stops capture sessions |
| Filtering and Export | Filters traffic and exports session data |
| Device Inventory | Displays detected devices |
| Multi-Agent System | Connects multiple agents to one dashboard |
| Authentication | Controls access to protected operations |
| Security Controls | Encryption, TLS, login protection, audit logs and agent authentication |

---

# 5. Software Risk Issues

The following risks are considered important for PPS:

| Risk | Effect on System | Risk Level |
|---|---|---|
| Packet loss during capture | Some network traffic may not be available for analysis | High |
| Incorrect packet timestamps | Events may appear in the wrong order | Medium |
| PCAPNG corruption | Captured data may become unusable | High |
| Incorrect Zeek output | Important network events may not be detected | High |
| False anomaly alerts | Operator may receive unnecessary alerts | Medium |
| Missed anomaly alerts | Important abnormal activity may not be shown | High |
| Dashboard refresh delay | Operator may not see current information | Medium |
| Agent communication failure | Data from an agent may not reach dashboard | High |
| Unauthorized access | Captured network information may be exposed | High |
| High CPU/RAM usage | System may become slow during capture | Medium |
| Long-running capture failure | Sessions may stop unexpectedly | High |
| Requirement misunderstanding | Test results may not match the intended system behaviour | Medium |

Testing will give higher attention to the high-risk areas.

## 5.1 Security Validation

Security requirements will be tested separately because PPS handles captured network information.

The following security requirements will be validated:

| Requirement | Security Validation |
|---|---|
| SEC-REQ-01 | Verify that stored PCAP files and Zeek logs are encrypted |
| SEC-REQ-02 | Verify that agent-dashboard and browser-dashboard communication uses TLS 1.2 or above |
| SEC-REQ-03 | Verify login requirement and account lock after five failed attempts |
| SEC-REQ-04 | Verify management API is not bound to the capture interface |
| SEC-REQ-05 | Verify session start/stop, export and configuration changes are recorded in audit logs |
| SEC-REQ-06 | Verify that only registered/authenticated agents can send data |

Security tests must pass before the corresponding protected features are considered complete.

---

# 6. Features to Be Tested

The following user-visible features will be tested:

1. Starting and stopping a capture session.
2. Capturing supported network traffic.
3. Importing PCAP/PCAPNG files.
4. Viewing live dashboard information.
5. Viewing alerts.
6. Filtering and searching traffic.
7. Exporting a session.
8. Viewing session history.
9. Viewing detected devices.
10. Registering monitoring agents.
11. Viewing data from multiple agents.
12. Logging into the system.
13. Controlling protected operations after authentication.
14. System performance during normal capture.
15. Long-duration operation.
16. Resource usage.
17. Dashboard compatibility.
18. Security controls.

---

# 7. Features Not to Be Tested

The following will not be directly tested in this release:

1. Packet injection, because it is outside the PPS scope.
2. Wi-Fi key cracking, because it is outside the PPS scope.
3. Dedicated hardware functionality, because the current system is software-based.
4. Public cloud deployment, because it is outside the current scope.
5. Multi-dashboard federation, because the SRS specifies one central dashboard per deployment.
6. Unsupported live capture on operating systems where the required interface is not available.

Where live capture cannot be performed because of hardware limitations, PCAP/PCAPNG import will be used where applicable.

---

# 8. Approach

## 8.1 Testing Levels

### Unit Testing

Developers will test individual components of the system.

Examples include:

- Packet processing functions.
- File handling.
- Anomaly calculation.
- Authentication functions.
- API functions.

### Integration Testing

Integration testing will verify that different components work together.

Examples:

- Capture agent to local storage.
- Stored PCAP to Zeek.
- Zeek output to dashboard.
- Agent to central dashboard.
- Authentication to protected operations.

### System Testing

The complete PPS system will be tested from the user's point of view.

The tester will execute the test cases using the required input and compare the actual result with the expected result.

### Regression Testing

Previously passed tests will be repeated after important fixes or changes to make sure that existing functionality has not been broken.

---

## 8.2 Testing Types

The following testing types will be used:

- Functional testing
- Non-functional testing
- Security testing
- Performance testing
- Reliability testing
- Usability testing
- Compatibility testing
- Scalability testing
- Regression testing

---

## 8.3 Test Design Approach

Test cases will be created directly from the functional and non-functional requirements in the SRS.

For each test case:

1. Required preconditions will be identified.
2. Test input will be provided.
3. Steps will be executed.
4. Actual output will be recorded.
5. Actual output will be compared with expected output.
6. The test will be marked Pass or Fail.
7. Defects will be recorded if the expected result is not obtained.

Both normal and invalid inputs will be used where applicable.

---

## 8.4 Test Data

The following test data will be used:

- Sample PCAP/PCAPNG files.
- Live network traffic on an authorized test network.
- Test BLE advertisements where available.
- Ethernet traffic.
- Sample traffic containing known ARP spoofing behaviour.
- Sample traffic representing a rogue/evil-twin AP case.
- Normal and abnormal traffic for anomaly testing.
- Valid and invalid login credentials.
- Registered and unregistered agent credentials.

---

## 8.5 Defect Handling

When a test fails, the tester will record:

- Test case ID
- Requirement ID
- Description of the defect
- Steps to reproduce
- Expected result
- Actual result
- Severity
- Status

After the developer fixes the defect, the tester will execute the failed test again.

Related regression tests will also be executed when necessary.

---

# 9. Item Pass/Fail Criteria

A test case will be marked **Pass** when the actual result matches the expected result and the related requirement is satisfied.

A test case will be marked **Fail** when:

- The expected result is not obtained.
- The required function does not work.
- The measured value is outside the specified requirement.
- A security control can be bypassed.
- The system produces an incorrect or incomplete result.

## Overall Test Completion Criteria

Testing for this release will be considered complete when:

1. All planned test cases have been executed.
2. All high-severity defects affecting required functionality are fixed and retested.
3. Required security tests have been executed.
4. Functional and non-functional requirements covered by this plan have been evaluated.
5. Test results and defects have been recorded.
6. SRS traceability has been updated.

---

# 10. Suspension Criteria and Resumption Requirements

Testing may be suspended when:

- The application cannot start.
- A critical function required for most test cases is unavailable.
- The test environment is not working.
- Test data is unavailable or corrupted.
- A critical security issue is discovered.
- A major system failure prevents meaningful testing.

Testing can resume when:

- The blocking defect is fixed.
- The required build is available.
- The test environment is restored.
- Required test data is available.
- The affected functionality has been verified again.

After resumption, previously affected test cases will be repeated.

---

# 11. Test Deliverables

The following test deliverables will be maintained:

1. Software Test Plan.
2. Functional test cases.
3. Non-functional test cases.
4. Security test cases.
5. Requirements Traceability Matrix.
6. Test execution results.
7. Defect/issue records.
8. Test logs or screenshots where required.
9. Regression test results.

The IEEE reference also identifies test plans, test cases, test outputs, error logs and problem reports as possible test deliverables. 

---

# 12. Remaining Test Tasks

Status of the testing tasks at the end of Sprint 3 (19 Nov 2026):

| Task | Responsible Person | Status |
|---|---|---|
| Review SRS requirements for testability | Samhitha | Completed (27 Sep) |
| Prepare Test Plan | Samhitha | Completed (27 Sep; updated in #40, #70, #84, #86) |
| Prepare functional test cases | Samhitha | Completed (TC-01 to TC-18) |
| Prepare non-functional test cases | Samhitha | Completed (NTC-01 to NTC-07) |
| Prepare security test cases | Samhitha | Completed (STC-01 to STC-07) |
| Execute test cases after working build is available | Samhitha + Team | Completed for automated, browser and measurement tests (see Section 22). NTC-01, NTC-02 and NTC-04 not run (no traffic generator or long-run setup) |
| Run the usability study (NTC-03) with three first-time users | Aiman | Completed 19 Nov (#77, PR #88) |
| Record defects | Samhitha + Team | Completed (#43, #51, #53; `docs/Issue_16_Bug_Report_Drafts.md`) |
| Fix reported defects | Developers | Completed (#47, #52, #54; #53 closed as a duplicate of #51) |
| Perform regression testing | Samhitha + Developers | Completed: CI runs the full suite on every pull request |
| Update final test results | Samhitha + Akshat | Completed (#70, #84, #85, #86) |

---

# 13. Environmental Needs

The testing environment will include:

- Linux system for the main PPS agent and live capture testing.
- Python 3.11 or later.
- Zeek 6.x.
- tshark/tcpdump as required.
- Wi-Fi interface supporting monitor mode where available.
- Ethernet interface for Ethernet capture testing.
- Bluetooth interface for BLE testing.
- SQLite.
- FastAPI backend.
- Web browser for dashboard testing.
- Chrome, Firefox and Edge for compatibility testing.
- Sample PCAP/PCAPNG files.
- Authorized test network for live capture testing.
- Multiple machines or simulated agents for multi-agent testing.

The exact hardware used may vary depending on availability.

---

# 14. Staffing and Training Needs

The project team consists of four members.

Basic knowledge required for testing includes:

- Basic networking concepts.
- PCAP/PCAPNG files.
- Basic Linux commands.
- Basic understanding of the PPS dashboard.
- Basic understanding of Zeek output.
- Basic Git usage.
- Basic testing concepts.

The tester will be responsible for preparing and executing the test cases, while developers will help with technical issues and defect fixes.

---

# 15. Responsibilities

| Team Member | Responsibility |
|---|---|
| Akshat Sharma | Team coordination, development and review |
| Aiman Nawab | Development and defect fixing |
| Akshay V | Development and defect fixing |
| Samhitha Alluru | Test Plan, test cases, test execution, defect recording, retesting and traceability |

All team members may participate in reviews and discussions related to testing.

---

# 16. Schedule

Testing activities will be performed along with the development process.

| Activity | Planned Time |
|---|---|
| SRS review and test planning | 26–27 Sept 2026 |
| Test case preparation | 27 Sept 2026 |
| Test Plan review | 27 Sept 2026 |
| Initial test execution | After testable build is available |
| Defect reporting | During testing |
| Defect fixing | After defects are reported |
| Retesting and regression testing | After fixes |
| Final test documentation | Before submission |

If the working build is delayed, the test execution schedule will also move accordingly.

---

# 17. Planning Risks and Contingencies

| Risk | Contingency |
|---|---|
| Live Wi-Fi capture is unavailable | Use PCAP/PCAPNG import |
| BLE hardware is unavailable | Use available sample data where possible |
| Development build is delayed | Complete documentation and test case preparation first |
| Test data is unavailable | Create or use authorized sample PCAP files |
| A critical defect blocks testing | Report it and resume affected tests after the fix |
| Multiple physical machines are unavailable | Use available machines or suitable test-agent setup |
| Requirement changes during development | Update affected test cases and traceability |

---

# 18. Approvals

The Test Plan was reviewed by the project team through pull requests before final submission.

| Role | Name | Approval |
|---|---|---|
| Team Leader | Akshat Sharma | Approved (19 Nov 2026) |
| Developer | Aiman Nawab | Pending |
| Developer | Akshay V | Pending |
| Tester | Samhitha Alluru | Prepared |

---

# 19. Glossary

| Term | Meaning |
|---|---|
| PPS | Pocket Packet Sniffer |
| PCAP | File format used to store captured network packets |
| PCAPNG | Extended packet capture file format |
| BLE | Bluetooth Low Energy |
| Zeek | Network monitoring and analysis framework |
| Agent | Running instance of PPS on a host machine |
| Dashboard | Web interface used to view and control PPS |
| Operator | User who runs and views capture sessions |
| Admin | User who manages agents and accounts |
| Anomaly | Traffic behaviour that differs from the configured baseline |
| TLS | Protocol used to secure network communication |
| API | Application Programming Interface |
| OUI | Part of a MAC address used to identify a manufacturer |


# 20. Test Case Specification

The following test cases are derived from the functional, non-functional and security requirements in the PPS SRS.

## 20.1 Functional Test Cases

### TC-01 — Start Packet Capture

**Requirement:** FR-01 / FR-03  
**Priority:** High

**Precondition:** PPS agent is running and a supported capture interface is available.

**Steps:**
1. Log in to the dashboard.
2. Select a supported network interface.
3. Click Start Capture.
4. Generate normal network traffic.
5. Observe the capture session.

**Expected Result:**  
The capture starts successfully and packets are captured from the selected interface.

**Actual Result:** Automated tests pass for the capture adapter contract, Ethernet adapter (promiscuous mode, privilege errors), capture manager and per-interface start controls (`test_capture_adapter`, `test_ethernet_adapter`, `test_capture_manager`, `test_issue12_interface_controls`). Live capture on a real interface needs administrator rights and Npcap and was not executed in the test run; the one real-interface test is skipped on Windows (needs an unprivileged Linux user).  
**Status:** Partial - automated tests pass; live capture on real hardware not executed.

---

### TC-02 — Stop Capture and Create PCAPNG

**Requirement:** FR-05  
**Priority:** High

**Precondition:** A capture session is running.

**Steps:**
1. Start a capture session.
2. Allow packets to be captured for a short period.
3. Click Stop Capture.
4. Check the session output.

**Expected Result:**  
The session stops and a readable PCAPNG file is created for the session.

**Actual Result:** Automated tests pass for stopping sessions and writing one PCAPNG per session with monotonic millisecond timestamps (`test_session_recorder`, `test_capture_manager`, `test_issue12_interface_controls`).  
**Status:** Pass (automated)

---

### TC-03 — Import PCAP File

**Requirement:** FR-06  
**Priority:** High

**Precondition:** A valid PCAP/PCAPNG file is available.

**Steps:**
1. Log in.
2. Select the import option.
3. Upload a valid PCAP/PCAPNG file.
4. Start processing.
5. Check the resulting session.

**Expected Result:**  
The file is accepted and processed through the same analysis pipeline used for a completed capture session.

**Actual Result:** Automated tests pass: .pcap/.pcapng accepted by extension and magic bytes, other files rejected, imported file analysed like a live session (`test_pcap_import`). Also shown in demos/sprint1.mp4 and demos/sprint2.mp4.  
**Status:** Pass

---

### TC-04 — Generate Zeek Logs

**Requirement:** FR-07  
**Priority:** High

**Precondition:** A valid completed capture or imported PCAP is available.

**Steps:**
1. Process the capture.
2. Wait for Zeek analysis to complete.
3. Check the generated output.

**Expected Result:**  
At minimum, `conn.log`, `dns.log`, `http.log` and `notice.log` are generated where applicable.

**Actual Result:** Real Zeek 9.0.0 integration tests pass (`test_zeek_fixtures`, run with PPS_RUN_ZEEK_TESTS=1 and in the CI `zeek-detections` job): conn, dns and http logs from `http_dns.pcap`; notice.log alerts for SQL injection, ARP spoofing and evil-twin APs. Unit tests cover analysis failures (`test_session_analysis`).  
**Status:** Pass

---

### TC-05 — Display Dashboard Alerts

**Requirement:** FR-10  
**Priority:** High

**Precondition:** A capture/session containing a generated Zeek Notice or anomaly is available.

**Steps:**
1. Start or process the session.
2. Open the dashboard.
3. Check the alerts panel.

**Expected Result:**  
The dashboard displays the alert and identifies its source and originating agent.

**Actual Result:** Automated tests pass: Zeek notices become alerts labelled with source and agent, served by `/api/v1/alerts` and shown in the dashboard Alerts table (`test_dashboard_alerts`, `test_tc05_dashboard_alerts`, `test_multi_agent`). Shown in both demo videos.  
**Status:** Pass

---

### TC-06 — Dashboard Refresh

**Requirement:** FR-11  
**Priority:** Medium

**Precondition:** An active capture session is running.

**Steps:**
1. Open the live dashboard.
2. Start a capture.
3. Observe the live statistics for one minute.
4. Measure the time between updates.

**Expected Result:**  
The live dashboard refreshes at least every 5 seconds.

**Actual Result:** Automated tests pass: the dashboard refreshes every 5 seconds (`test_dashboard_alerts`, `test_tc06_dashboard_refresh`). In demos/sprint1.mp4 new alerts appear within 5 seconds of the import.  
**Status:** Pass

---

### TC-07 — Filter Traffic

**Requirement:** FR-14  
**Priority:** Medium

**Precondition:** A session containing different types of traffic is available.

**Steps:**
1. Open the session.
2. Apply a protocol filter.
3. Apply an address filter.
4. Apply a time-range filter.

**Expected Result:**  
The displayed traffic changes according to the selected filters.

**Actual Result:** Automated tests pass for filtering by protocol, address, time range and agent (`test_traffic`, `test_tc07_traffic_filter`, `test_multi_agent`).  
**Status:** Pass

---

### TC-08 — Export Session

**Requirement:** FR-15  
**Priority:** Medium

**Precondition:** A completed session is available and the user is authenticated.

**Steps:**
1. Open a completed session.
2. Select Export.
3. Download the generated archive.
4. Check its contents.

**Expected Result:**  
A single archive containing the PCAPNG and related logs is generated successfully.

**Actual Result:** Automated tests pass: a session exports as one ZIP with the capture, Zeek logs and a manifest; login required; unknown sessions and paths outside the results folder are rejected (`test_session_export`, `test_tc08_session_export`). Delivered after the Sprint 2 freeze (#66).  
**Status:** Pass (post-freeze)

---

### TC-09 — Register Monitoring Agent

**Requirement:** FR-18 / FR-19  
**Priority:** High

**Precondition:** Admin is authenticated and another agent is available.

**Steps:**
1. Open the agent management page.
2. Register a new agent.
3. Generate an agent API key and copy the displayed key securely.
4. Verify the key is displayed only once and cannot be retrieved again.
5. Provide the key to the agent.
6. Verify the stored credential is hashed, not stored in plaintext.
7. Connect the agent using its API key.
8. Confirm the authenticated agent appears in the dashboard.

**Expected Result:**  
The agent is successfully registered and appears in the dashboard.

**Actual Result:** Automated tests pass: an Admin registers an agent and receives a unique API key once; only a hash is stored; the agent appears in `/api/v1/agents` and the dashboard Agents table (`test_agent_registration`). Shown in demos/sprint2.mp4.  
**Status:** Pass

---

### TC-10 — Authentication Before Protected Operation

**Requirement:** FR-20 / SEC-REQ-03  
**Priority:** High

**Precondition:** PPS dashboard is available.

**Steps:**
1. Open the dashboard URL in a new unauthenticated browser session.
2. Verify that dashboard pages and protected dashboard data are not accessible before login.
3. Try to start a capture and export a session without logging in.
4. Verify the user is redirected to login or receives an authentication error.
5. Log in with valid credentials.
6. Verify the dashboard loads and authorized operations are accessible.

**Expected Result:**  
Dashboard access and protected operations are blocked before authentication. After successful login, the authorized dashboard and operations become available.

**Actual Result:** Automated tests pass: protected endpoints return 401 without a session; Operators cannot perform Admin actions (`test_auth_issue8`, `test_agent_registration`, `test_tc10_template`).  
**Status:** Pass

---


### TC-11 — Wi-Fi Packet Capture

**Requirement:** FR-01
**Priority:** High

**Precondition:** A supported Wi-Fi adapter is available and capture permissions are configured.

**Steps:**
1. Open the capture interface selection.
2. Select the Wi-Fi interface.
3. Start packet capture.
4. Generate Wi-Fi network traffic.
5. Stop the capture and inspect the resulting capture file.

**Expected Result:**
The selected Wi-Fi interface captures supported traffic and the resulting capture is available for inspection.

**Actual Result:** Automated tests pass (`test_wifi_capture`, 16 tests, also run on Windows in the CI `wifi-windows` job): Linux and Windows capability checks, clear errors for unsupported adapters and missing privileges, and Radiotap PCAPNG recording. Live monitor-mode capture was not executed because no monitor-capable adapter was available.  
**Status:** Partial - automated tests pass; live capture on real hardware not executed.

---

### TC-12 — BLE Scanning

**Requirement:** FR-02
**Priority:** High

**Precondition:** A supported Bluetooth adapter is available and Bluetooth permissions are enabled.

**Steps:**
1. Open the BLE scanning option.
2. Start BLE scanning.
3. Make a discoverable BLE device available nearby.
4. Observe the scan results.
5. Stop scanning.

**Expected Result:**
The scanner discovers available BLE devices and displays the supported device information.

**Actual Result:** Automated tests pass (`test_ble_capture`, 11 tests, also run on Windows in the CI `ble-windows` job): advertisements and scan responses are recorded with names and manufacturer data, scan duration is bounded and a second concurrent scan is rejected.  
**Status:** Pass (automated)

---

### TC-13 — Custom Zeek Detections

**Requirement:** FR-07 / FR-08
**Priority:** High

**Precondition:** Zeek processing is configured with custom detection rules.

**Steps:**
1. Start or import a capture containing traffic matching a configured custom detection.
2. Run Zeek processing.
3. Inspect the generated logs and alerts.
4. Repeat with traffic that does not match the detection.

**Expected Result:**
Matching traffic triggers the appropriate custom detection, while unrelated traffic does not produce that detection.

**Actual Result:** Real Zeek 9.0.0 tests pass (`test_zeek_fixtures`, CI `zeek-detections` job): `arp_spoof.pcap` and `evil_twin_beacons.pcap` raise the custom notices as session alerts; benign ARP repeats, probes, expired bindings and approved access points do not alert. Unit tests in `test_ap_evidence` and `test_zeek_runner`. Shown in demos/sprint2.mp4.  
**Status:** Pass

---

### TC-14 — Device Inventory

**Requirement:** FR-16
**Priority:** High

**Precondition:** Packet capture is running and devices are generating network traffic.

**Steps:**
1. Start packet capture.
2. Generate traffic from multiple devices.
3. Open the device inventory view.
4. Inspect the discovered device entries.
5. Refresh the inventory.

**Expected Result:**
Discovered devices are listed with the device information supported by the application.

**Actual Result:** Automated tests pass (`test_devices`, 26 tests): unique MAC and BLE addresses are listed from captures and BLE scans with OUI manufacturer names, unknown prefixes resolve to "Unknown", and `GET /api/v1/devices` requires login. The inventory is available through the API; there is no dashboard table.  
**Status:** Pass (automated, API only)

---

### TC-15 — Cross-Interface Correlation

**Requirement:** FR-17
**Priority:** High

**Precondition:** At least two supported capture interfaces are available.

**Steps:**
1. Start capture on two supported interfaces.
2. Generate traffic that can be observed across the interfaces.
3. Open the combined monitoring or correlation view.
4. Inspect the correlated results.

**Expected Result:**
The application presents the supported cross-interface correlation results without incorrectly treating unrelated traffic as the same event.

**Actual Result:** Automated tests pass (`test_correlation`, 21 tests): observations on different interfaces with the same vendor and overlapping times are reported as "probable" with their evidence; unrelated vendors, non-overlapping times and the same interface are not matched; records are never merged.  
**Status:** Pass (automated)

---

### TC-16 — Multi-Agent Dashboard View

**Requirement:** FR-19 / NFR-07
**Priority:** High

**Precondition:** At least two monitoring agents are registered and connected.

**Steps:**
1. Log in to the dashboard.
2. Connect multiple registered agents.
3. Open the Agents or multi-agent monitoring view.
4. Inspect the status and information for each agent.
5. Disconnect one agent and refresh the view.

**Expected Result:**
The dashboard displays multiple agents and reflects their available connection status and monitoring information.

**Actual Result:** Automated tests pass (`test_multi_agent`, 20 tests): reports from two agents appear in one view, drill-down to one agent, online state and counts, no duplicates on resend, unregistered or revoked agents rejected. Two agents shown in demos/sprint2.mp4; ten agents measured in a real browser for NTC-06.  
**Status:** Pass

---

### TC-17 — Export Audit Log

**Requirement:** SEC-REQ-05
**Priority:** High

**Precondition:** An Admin is authenticated and at least one session export has been performed.

**Steps:**
1. Log in as an Admin.
2. Export a session.
3. Open the audit log export.
4. Verify the recorded user, timestamp and export details.
5. Log in as a non-Admin user and attempt to access the audit export.

**Expected Result:**
The export action is recorded with the available audit details. Access to the audit export is restricted to Admin users.

**Actual Result:** Automated tests pass (`test_session_export`, `test_tc08_session_export`): each export is recorded with session, user, time and archive size, and the full audit log is available to Admin users only (#71). Session start/stop and configuration changes are not audited (see STC-04).  
**Status:** Pass (export audit)

---

### TC-18 — Anomaly Detection

**Requirement:** FR-09
**Priority:** High

**Precondition:** Zeek analysis is available; the anomaly settings are the defaults (10-second intervals, 30-interval window, 3 standard deviations).

**Steps:**
1. Import `tests/fixtures/traffic_spike.pcap`, which contains steady traffic from one host followed by a sudden burst.
2. Open the dashboard Alerts table.
3. Import `tests/fixtures/http_dns.pcap` (normal traffic).
4. Check the alerts again.

**Expected Result:**
The burst raises one `PPS::Traffic_Spike` alert with source `anomaly`, naming the host, protocol and baseline. Normal traffic raises no anomaly alert.

**Actual Result:** Automated tests pass (`test_anomaly`, 16 tests, and `test_traffic_spike_raises_anomaly_alert_with_real_zeek` in the CI `zeek-detections` job): the spike fixture raises exactly one anomaly alert; steady traffic, short histories and quiet hosts do not; settings are read from the environment and invalid values are rejected. The check runs when a session is analysed, not on live traffic (see Deviations DEV-15).
**Status:** Pass

---

# 20.2 Non-Functional Test Cases

### NTC-01 — Capture Performance

**Requirement:** NFR-01  
**Priority:** High

**Steps:**
1. Run one PPS agent on the test machine.
2. Generate traffic up to approximately 50 Mbps.
3. Continue the test for 10 minutes.
4. Measure packet loss.

**Expected Result:**  
The agent sustains up to 50 Mbps aggregate throughput with no more than 1% frame loss during the 10-minute test.

**Actual Result:** Not executed (#31).  
**Status:** Not Run

---

### NTC-02 — Long Duration Capture

**Requirement:** NFR-02  
**Priority:** High

**Steps:**
1. Start a PPS capture session.
2. Maintain typical office traffic.
3. Run the agent for the required duration.
4. Monitor storage usage.

**Expected Result:**  
The agent supports at least 8 hours of continuous capture at typical office load within the 64 GB storage limit before rotation.

**Actual Result:** Not executed (#31).  
**Status:** Not Run

---

### NTC-03 — Usability Test

**Requirement:** NFR-03  
**Priority:** Medium

**Steps:**
1. Give PPS to a first-time Operator.
2. Do not provide additional instructions.
3. Ask the user to start a session or import a sample PCAP.
4. Measure the time required to see live statistics.

**Expected Result:**  
The first-time Operator completes the task within 5 minutes without requiring documentation.

**Actual Result:** Run on 19 Nov 2026 by Aiman Nawab with three first-time users of PPS (all had used Wireshark or a similar tool). Each was given the sign-in details, the sample capture and the import command, and asked to get the capture into the tool and find what the dashboard reports. All three completed the task within 5 minutes: 2:50, 4:20 and 3:39. Points of friction: the certificate warning, quoting a path with a space in PowerShell, and no clear sign on the dashboard that an import had worked. Details in `docs/reports/Usability_Test_Sheet.md` (#77, PR #88).  
**Status:** Pass (3 of 3 within 5 minutes; at least 2 of 3 required)

---

### NTC-04 — Reliability Test

**Requirement:** NFR-05  
**Priority:** High

**Steps:**
1. Start one PPS agent.
2. Start a normal capture session.
3. Leave the agent running continuously.
4. Monitor whether a manual restart is required.

**Expected Result:**  
The agent runs continuously for at least 4 hours without a manual restart.

**Actual Result:** Not executed (#31).  
**Status:** Not Run

---

### NTC-05 — Resource Usage

**Requirement:** NFR-06  
**Priority:** Medium

**Steps:**
1. Start one PPS agent.
2. Measure RAM usage while idle.
3. Generate typical office network traffic.
4. Monitor CPU usage during the test.

**Expected Result:**  
RAM usage is no more than 500 MB at idle and CPU usage does not exceed one sustained CPU core during typical load.

**Actual Result:** Issue #76 measured an offline recorder replay: peak idle worker RSS 113.54 MB; mean/peak one-second CPU samples 5.48%/17.00% of one core over 30 seconds. This excludes live acquisition and Zeek; typical office load remains unverified. See [method and raw evidence](Resource_Scalability.md).

**Status:** Partial — replay resource measurements only.

---

### NTC-06 — Multi-Agent Scalability

**Requirement:** NFR-07  
**Priority:** High

**Steps:**
1. Register multiple test agents.
2. Connect 10 agents to the central dashboard.
3. Generate normal traffic from the agents.
4. Observe dashboard refresh time.

**Expected Result:**  
The dashboard supports at least 10 simultaneously registered agents without the live refresh interval exceeding 10 seconds.

**Actual Result:** Measured on 16 Nov 2026 with `scripts/measure_browser_refresh.py`: ten separately registered agents reported every second to one central service, and the signed-in dashboard was watched in Chromium for 60 seconds. All ten agents were shown online and the dashboard refreshed every 4.96 to 5.02 s (mean 5.00 s), within the 10 s limit. Raw result: `docs/measurements/ntc06_browser_refresh.json`. Issue #76 also ran ten separately authenticated CLI reporting processes against the API: all seven polling rounds showed ten online agents and ten sessions, and the slowest five-endpoint round took 0.0253 s (rounded up). See [method and raw evidence](Resource_Scalability.md).  
**Status:** Pass

---

### NTC-07 — Browser Compatibility

**Requirement:** NFR-08  
**Priority:** Medium

**Steps:**
1. Open the dashboard using Chrome.
2. Check the main dashboard functions.
3. Repeat using Firefox.
4. Repeat using Edge.
5. Test at a viewport width of at least 360 pixels.

**Expected Result:**  
The core dashboard functions render and work correctly on all three supported browsers.

**Actual Result:** The Playwright checks (`test_tc32_browser_checks`, rewritten in #81) sign in, check every dashboard section at 360, 390, 768 and 1280 px with no sideways scrolling, check the automatic refresh and sign out. All checks pass in Chromium, Firefox and Edge, and the CI `browser-checks` job runs them on every pull request.
**Status:** Pass

---

# 20.3 Security Test Cases

### STC-01 — Encryption of Stored Data

**Requirement:** SEC-REQ-01  
**Priority:** High

**Steps:**
1. Complete a capture session.
2. Locate the stored PCAP and Zeek log files.
3. Check whether protected data is stored in encrypted form.
4. Attempt to access the data without the required passphrase/key.

**Expected Result:**  
Captured PCAP files and Zeek logs are encrypted at rest and cannot be read without the required key/passphrase.

**Actual Result:** Encryption at rest was not implemented (#20); captures and logs are stored unencrypted. See docs/Deviations.md DEV-14.  
**Status:** Fail - not implemented.

---

### STC-02 — TLS Communication

**Requirement:** SEC-REQ-02  
**Priority:** High

**Steps:**
1. Connect the agent to the dashboard.
2. Verify the dashboard is accessed through an HTTPS URL.
3. Observe the negotiated TLS protocol and certificate validation.
4. Attempt to access the dashboard using plain HTTP.
5. Verify HTTP is disabled or redirected securely to HTTPS, according to configuration.

**Expected Result:**  
Agent-dashboard and dashboard-browser communication uses TLS 1.2 or above and plain HTTP is disabled by default.

**Actual Result:** Automated tests against a real HTTPS server pass: TLS 1.2 or 1.3 negotiated, untrusted certificates rejected, agents report over HTTPS, session cookie marked Secure (`test_tls`).  
**Status:** Pass

---

### STC-03 — Failed Login Lockout

**Requirement:** SEC-REQ-03  
**Priority:** High

**Steps:**
1. Open the login page.
2. Enter an incorrect password five times.
3. Attempt another login.
4. Observe the account status.

**Expected Result:**  
The account is locked for 15 minutes after five failed login attempts.

**Actual Result:** Automated tests pass: Argon2 password hashing; the account locks after 5 failed attempts and unlocks after 15 minutes (`test_auth_issue8`).  
**Status:** Pass

---

### STC-04 — Audit Logging

**Requirement:** SEC-REQ-05  
**Priority:** High

**Steps:**
1. Log in as an authorized user.
2. Start a session.
3. Stop the session.
4. Export a session.
5. Make a configuration change.
6. Check the audit log.

**Expected Result:**  
The audit log records the required actions together with information about who performed them and when.

**Actual Result:** Session exports are audit-logged with user, time and size (`test_session_export`). Session start/stop and configuration changes are not audited.  
**Status:** Partial - exports only.

---

### STC-05 — Unregistered Agent Rejection

**Requirement:** SEC-REQ-06  
**Priority:** High

**Steps:**
1. Configure an agent with an invalid or unregistered credential.
2. Try to connect it to the dashboard.
3. Observe the dashboard response.

**Expected Result:**  
The dashboard rejects data from the unregistered or unauthenticated agent.

**Actual Result:** Automated tests pass: unknown, malformed, wrong-secret and revoked agent keys get 401, and reports from them are rejected before parsing (`test_agent_registration`, `test_multi_agent`).  
**Status:** Pass

---

### STC-06 — Management API Binding

**Requirement:** SEC-REQ-04  
**Priority:** High

**Steps:**
1. Configure a capture interface.
2. Start the PPS management service.
3. Check the address/interface on which the management API is listening.
4. Compare it with the active capture interface.

**Expected Result:**  
The management API binds only to the configured management address and does not bind to the interface being actively captured.

**Actual Result:** Automated tests pass: the service binds to 127.0.0.1 by default or the configured PPS_MGMT_HOST, and serves HTTPS unless plain HTTP is explicitly allowed (`test_tls`).  
**Status:** Pass

---

### STC-07 — Agent Impersonation

**Requirement:** SEC-REQ-06
**Priority:** High

**Steps:**
1. Register two agents, A and B.
2. Send a report with agent A's API key whose body claims to come from agent B.
3. Send a valid report from agent A.
4. Check the agent name shown on the reported data.

**Expected Result:**
The report that claims another agent's identity is rejected. Data is always labelled with the agent the API key belongs to.

**Actual Result:** Automated tests pass (`test_multi_agent::test_agent_cannot_claim_another_identity`): a report body with an agent identity field is rejected with 422, and accepted reports are stored under the agent name taken from the key.
**Status:** Pass

---

# 21. Requirements Traceability Matrix

| Requirement | Test Case |
|---|---|
| FR-01 | TC-01, TC-11 |
| FR-02 | TC-01, TC-12 |
| FR-03 | TC-01 |
| FR-04 | TC-02 |
| FR-05 | TC-02 |
| FR-06 | TC-03 |
| FR-07 | TC-04 |
| FR-08 | TC-04, TC-13 |
| FR-09 | TC-05, TC-18 |
| FR-10 | TC-05 |
| FR-11 | TC-06 |
| FR-12 | TC-01, TC-02 |
| FR-13 | TC-03 |
| FR-14 | TC-07 |
| FR-15 | TC-08 |
| FR-16 | TC-05, TC-14 |
| FR-17 | TC-05, TC-15 |
| FR-18 | TC-09 |
| FR-19 | TC-09, TC-16, NTC-06 |
| FR-20 | TC-10 |
| NFR-01 | NTC-01 |
| NFR-02 | NTC-02 |
| NFR-03 | NTC-03 |
| NFR-04 | Developer unit-test evidence |
| NFR-05 | NTC-04 |
| NFR-06 | NTC-05 |
| NFR-07 | NTC-06 |
| NFR-08 | NTC-07 |
| SEC-REQ-01 | STC-01 |
| SEC-REQ-02 | STC-02 |
| SEC-REQ-03 | STC-03, TC-10 |
| SEC-REQ-04 | STC-06 |
| SEC-REQ-05 | STC-04, TC-17 |
| SEC-REQ-06 | STC-05, STC-07, TC-09 |
| Wi-Fi capture | TC-11 |
| BLE scanning | TC-12 |
| FR-07 / FR-08 custom Zeek detections | TC-13 |
| Device inventory | TC-14 |
| Cross-interface correlation | TC-15 |
| FR-19 / NFR-07 multi-agent view | TC-16 |
| SEC-REQ-05 export audit log | TC-17 |
| FR-09 anomaly detection | TC-18 |
| SEC-REQ-06 agent impersonation | STC-07 |

---

# 22. Test Execution Summary

## Automated test execution

**Date:** 31 Oct 2026, release `v1.1` plus #67 and #69 (main at the end of Sprint 2 work).

**Command:** `PPS_RUN_ZEEK_TESTS=1 python -m pytest tests --cov` (real Zeek 9.0.0 via Docker)

**Environment:** Windows 11, Python 3.12.3, pytest 9.1.1. CI additionally runs the suite on Ubuntu, the real-Zeek job, and Windows Wi-Fi and BLE jobs on every pull request.

**Actual result:** 294 passed, 1 skipped, 0 failed. `ruff check .` reports no problems.

| Result | Count | Interpretation |
|---|---:|---|
| Passed | 294 | Unit, integration and real-Zeek tests passed |
| Skipped | 1 | `test_real_unprivileged_start_fails_with_a_clear_error` needs an unprivileged Linux user |
| Failed | 0 | |

The browser checks in `tests/integration/test_tc32_browser_checks.py` were not part of this run (see NTC-07).

**Statement coverage per package:** pps_agent 94%, pps_analysis 96%, pps_capture 92%, pps_central 94%, pps_contracts 100%; each meets the NFR-04 threshold of 70%, enforced in CI.

## Summary of results

| Status | Test cases |
|---|---|
| Pass | TC-02 to TC-10, TC-12 to TC-18, NTC-03, NTC-06, NTC-07, STC-02, STC-03, STC-05, STC-06, STC-07 |
| Partial | TC-01 and TC-11 (live capture on real hardware not executed), NTC-05 (replay only), STC-04 (exports only) |
| Fail | STC-01 (encryption at rest not implemented) |
| Not Run | NTC-01, NTC-02, NTC-04 |

TC-08 passed against work merged after the Sprint 2 freeze. Requirements not delivered are explained in docs/Deviations.md (DEV-14, DEV-15).

## Sprint 3 execution (16 to 19 Nov 2026)

**Command:** `python -m pytest --cov` on `main` after #79 to #85, Windows 11, Python 3.12.3.

**Actual result:** 313 passed, 10 skipped, 0 failed. The 9 real-Zeek tests are skipped locally and run in the CI `zeek-detections` job; the other skipped test needs an unprivileged Linux user. Statement coverage 95.1%, branch coverage 86.7% (see `docs/reports/Code_Coverage_Report.md` and `Branch_Coverage_Report.md`). Unit-test results by module are in `docs/reports/Unit_Test_Report.md` (#73).

The browser checks (NTC-07) ran in the CI `browser-checks` job, and the ten-agent refresh measurement (NTC-06) was run with `scripts/measure_browser_refresh.py`. NTC-03 (usability study) was run on 19 Nov with three first-time users, all within 5 minutes (`docs/reports/Usability_Test_Sheet.md`).
