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
| FR-01 / FR-03 (as recorded in the Test Plan) | TC-01 — Start Packet Capture | System | #7 (template/traceability task) | Not Run — functional test not executed |
| To be verified against SRS | TC-06 — verify exact test case title in Test Plan | Unit/Integration — verify | #7 | Starter test passed; functional coverage unverified |
| To be verified against SRS | TC-10 — verify exact test case title in Test Plan | Unit/Integration — verify | #7 | Starter test passed; functional coverage unverified |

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
