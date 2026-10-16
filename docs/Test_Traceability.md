# Test Traceability Matrix

**Project:** Pocket Packet Sniffer (PPS)  
**Prepared by:** Samhitha Alluru  
**Test Plan ID:** PPS-TP-01  
**Related GitHub Issue:** #7  
**Version:** 1.0

## 1. Purpose

This document maps software requirements to test cases and related GitHub issues. It supports requirement coverage tracking and records test execution status.

## 2. Test Levels

- **Unit Testing:** Tests individual functions and components.
- **Integration Testing:** Tests whether different components work together correctly.
- **System Testing:** Tests the complete system from the user's point of view.

## 3. Traceability Table

| Requirement ID | Test Case ID | Test Level | GitHub Issue | Status |
|---|---|---|---|---|
| FR-01 / FR-02 / FR-03 / FR-12 | TC-01 — Start Packet Capture | System | #7 | Not Run |
| FR-04 / FR-05 / FR-12 | TC-02 — Stop Capture and Create PCAPNG | System | #7 | Not Run |
| FR-06 / FR-13 | TC-03 — Import PCAP File | Integration | #7 | Not Run |
| FR-07 / FR-08 | TC-04 — Generate Zeek Logs | Integration | #7 | Not Run |
| FR-09 / FR-10 / FR-16 / FR-17 | TC-05 — Display Dashboard Alerts | Integration | #7 | Not Run |
| FR-11 | TC-06 — Dashboard Refresh | Integration | #7 | Not Run |
| FR-14 | TC-07 — Filter Traffic | System | #7 | Not Run |
| FR-15 | TC-08 — Export Session | System | #7 | Not Run |
| FR-18 | TC-09 — Register Monitoring Agent | Integration | #7 | Not Run |
| FR-19 | TC-09, NTC-06 | Integration / Non-Functional | #7 | Not Run |
| FR-20 / SEC-REQ-03 | TC-10 — Authentication Before Protected Operation | System | #7 | Not Run |
| NFR-01 | NTC-01 — Capture Performance | System | #7 | Not Run |
| NFR-02 | NTC-02 — Long Duration Capture | System | #7 | Not Run |
| NFR-03 | NTC-03 — Usability Test | System | #7 | Not Run |
| NFR-04 | Developer unit-test evidence | Unit | #7 | Not Run |
| NFR-05 | NTC-04 — Reliability Test | System | #7 | Not Run |
| NFR-06 | NTC-05 — Resource Usage | System | #7 | Not Run |
| NFR-07 | NTC-06 — Multi-Agent Scalability | System | #7 | Not Run |
| NFR-08 | NTC-07 — Browser Compatibility | System | #7 | Not Run |
| SEC-REQ-01 | STC-01 — Encryption of Stored Data | Security | #7 | Not Run |
| SEC-REQ-02 | STC-02 — TLS Communication | Security | #7 | Not Run |
| SEC-REQ-03 | STC-03 — Failed Login Lockout; TC-10 | Security / System | #7 | Not Run |
| SEC-REQ-04 | STC-06 — Management API Binding | Security | #7 | Not Run |
| SEC-REQ-05 | STC-04 — Audit Logging | Security | #7 | Not Run |
| SEC-REQ-06 | STC-05 — Unregistered Agent Rejection; TC-09 | Security / Integration | #7 | Not Run |

## 4. Test File Naming Convention

Test files use the `test_tc<ID>_*.py` naming pattern required for the starter test structure.

| Test Case ID | Current Test File | Test Level |
|---|---|---|
| TC-01 | `tests/system/test_tc01_packet_capture.py` | System |
| TC-06 | `tests/integration/test_tc06_dashboard_refresh.py` | Integration |
| TC-10 | `tests/unit/test_tc10_template.py` | System test case; starter file currently under unit |

The TC-10 starter file location does not match its planned system test level. Move it to `tests/system/` when ready to align the folder structure with the Test Plan.

The unit, integration and system test files are starter templates. Their existence and successful execution do not establish that the corresponding PPS features work.

## 5. References

- `docs/SRS.md` — Software Requirements Specification
- `docs/Test_Plan.md` — Software Test Plan, Sections 20 and 21
- GitHub Issue #7 — pytest structure and test-case template mapped to Test Plan IDs

## 6. Notes

1. Requirement-to-test mappings are based on Section 21 of the Test Plan.
2. Test case titles are based on Section 20 of the Test Plan.
3. The related issue reference is #7 for this traceability task; individual feature issues may need separate references.
4. Starter tests confirm pytest discovery and execution only, not functional feature behaviour.
5. Keep actual test status as Not Run until the corresponding test has been executed and its expected result verified.
6. NFR-04 requires developer unit-test evidence, as specified in the Test Plan.
