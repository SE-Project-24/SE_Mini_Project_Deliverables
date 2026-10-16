
# Test Traceability Matrix

**Project:** Pocket Packet Sniffer (PPS)  
**Prepared by:** Samhitha Alluru  
**Test Plan ID:** PPS-TP-01  
**Related GitHub Issue:** #7  
**Version:** 1.0

## 1. Purpose

This document maps software requirements to their corresponding test cases and GitHub issues. It helps the testing team track which requirements are covered by testing and record the current test status.

## 2. Test Levels

- **Unit Testing:** Tests individual components, such as packet processing, file handling, anomaly calculation, authentication, and API functions.
- **Integration Testing:** Tests whether different components work together correctly.
- **System Testing:** Tests the complete Pocket Packet Sniffer system from the user's point of view.

## 3. Traceability Table
| Requirement ID | Test Case ID | Test Level | GitHub Issue | Status |
|---|---|---|---|---|
| FR-01 / FR-03 | TC-01 - Start Packet Capture | System | To be mapped | Not Run |
| To be confirmed from SRS | To be confirmed from Test Plan | Integration | To be mapped | Not Run |
| To be confirmed from SRS | To be confirmed from Test Plan | Unit | To be mapped | Not Run |

## 4. Test File Naming Convention

Test files will follow the naming convention specified in GitHub Issue #7.

Examples:

- `test_tc01_*.py` — test associated with test case TC-01
- `test_tc06_*.py` — test associated with test case TC-06
- `test_tc10_*.py` — test associated with test case TC-10

The exact test case IDs and filenames must match the project's Test Plan.

## 5. References

- `docs/SRS.md` — Software Requirements Specification
- `docs/Test_Plan.md` — Software Test Plan
- GitHub Issue #7 — Pytest structure and test-case template mapped to Test Plan IDs

## 6. Notes

1. Requirement IDs must be verified against the SRS.
2. Test case IDs must be verified against the Test Plan.
3. GitHub issue references must correspond to the relevant project tasks.
4. Test results must be recorded only after the tests have actually been executed.
5. Any missing requirement-to-test mappings must be updated as the project develops.
