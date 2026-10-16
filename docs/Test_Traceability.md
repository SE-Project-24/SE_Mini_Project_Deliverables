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


## 3. Traceability Table


## 3. Traceability Table

| Requirement ID | Test Case ID | Test Level | GitHub Issue | Status |
|---|---|---|---|---|
| FR-01 / FR-02 / FR-03 | TC-01 | System | #7 | Not Run |
| FR-04 / FR-05 | TC-02 | System | #7 | Not Run |
| FR-06 / FR-13 | TC-03 | Integration | #7 | Not Run |
| FR-07 / FR-08 | TC-04 | Integration | #7 | Not Run |
| FR-09 / FR-10 / FR-16 / FR-17 | TC-05 | Integration | #7 | Not Run |
| FR-11 | TC-06 | Integration | #7 | Not Run |
| FR-14 | TC-07 | System | #7 | Not Run |
| FR-15 | TC-08 | System | #7 | Not Run |
| FR-18 / FR-19 | TC-09 | Integration | #7 | Not Run |
| FR-20 / SEC-REQ-03 | TC-10 | System | #7 | Not Run |
| NFR-01 | NTC-01 | System | #7 | Not Run |
| NFR-02 | NTC-02 | System | #7 | Not Run |
| NFR-03 | NTC-03 | System | #7 | Not Run |
| NFR-04 | Developer unit-test evidence | Unit | #7 | Not Run |
| NFR-05 | NTC-04 | System | #7 | Not Run |
| NFR-06 | NTC-05 | System | #7 | Not Run |
| NFR-07 | NTC-06 | System | #7 | Not Run |
| NFR-08 | NTC-07 | System | #7 | Not Run |
| SEC-REQ-01 | STC-01 | System | #7 | Not Run |
| SEC-REQ-02 | STC-02 | System | #7 | Not Run |
| SEC-REQ-03 | STC-03 | System | #7 | Not Run |
| SEC-REQ-04 | STC-06 | System | #7 | Not Run |
| SEC-REQ-05 | STC-04 | System | #7 | Not Run |
| SEC-REQ-06 | STC-05 | Integration | #7 | Not Run |



## 4. Test File Naming Convention

Test files follow the naming convention `test_tc<ID>_*.py`.

| Test Case ID | Test File |
|---|---|
| TC-01 | `tests/unit/test_tc01_template.py` |
| TC-06 | `tests/unit/test_tc06_template.py` |
| TC-10 | `tests/unit/test_tc10_template.py` |

The files above are starter templates. Their test case titles, levels and requirement mappings must be confirmed against `docs/Test_Plan.md` before functional coverage is claimed.

## 5. References

- `docs/SRS.md` — Software Requirements Specification
- `docs/Test_Plan.md` — Software Test Plan
- GitHub Issue #7 — pytest structure and test-case template mapped to Test Plan IDs

## 6. Notes

1. Confirm requirement IDs against the SRS.
2. Confirm test case titles and test levels against the Test Plan.
3. Record the related GitHub issue where applicable.
4. A passing starter test confirms pytest discovery and execution only; it does not establish that the corresponding product feature works.
5. Update actual results and status after executing functional tests.
