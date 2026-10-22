\# Issue #16 — Bug Report Drafts



These are candidate defects based on the current automated test results. Verify each defect in the application and check existing GitHub issues before creating a new issue.



\## Candidate 1: Dashboard alerts are not displayed



\*\*Suggested title:\*\* Dashboard does not display generated alerts



\*\*Label:\*\* `bug`



\*\*Test evidence:\*\* `tests/integration/test\_tc05\_dashboard\_alerts.py::test\_tc05\_dashboard\_displays\_alerts` is XFAIL because dashboard alert display is not implemented.



\*\*Expected behavior:\*\* The dashboard displays generated alerts and identifies their source and originating agent.



\*\*Before filing:\*\* Confirm the current application behavior and check for a duplicate issue.



\## Candidate 2: Dashboard does not refresh automatically



\*\*Suggested title:\*\* Dashboard statistics do not refresh automatically



\*\*Label:\*\* `bug`



\*\*Test evidence:\*\* `tests/integration/test\_tc06\_dashboard\_refresh.py::test\_tc06\_dashboard\_refreshes\_automatically` is XFAIL because automatic dashboard refresh is not implemented.



\*\*Expected behavior:\*\* Live dashboard information refreshes at least every five seconds.



\*\*Before filing:\*\* Confirm the current application behavior and check for a duplicate issue.



\## Candidate 3: Protected operations lack authentication



\*\*Suggested title:\*\* Protected operations are not gated by authentication



\*\*Label:\*\* `bug`



\*\*Test evidence:\*\* `tests/system/test\_tc10\_template.py::test\_tc10\_protected\_operation\_requires\_authentication` is XFAIL because authentication is not implemented.



\*\*Expected behavior:\*\* Protected operations are blocked before authentication and become available after successful login.



\*\*Before filing:\*\* Confirm the current application behavior and check for a duplicate issue.



\## Reporting note



An expected failure (XFAIL) indicates a test failed as expected under its current configuration. Verify the application behavior before treating each candidate as a confirmed defect. Do not create duplicate issues.



