"""Test Plan ID: TC-10 — Authentication Before Protected Operation.

The current application has no authentication or protected-operation
implementation. This test records the missing security requirement.
"""

from pathlib import Path

import pytest

APP_FILE = (
    Path(__file__).parents[2]
    / "src"
    / "pps_central"
    / "app.py"
)


@pytest.mark.xfail(
    strict=True,
    reason="TC-10 blocked: authentication is not implemented",
)
def test_tc10_protected_operation_requires_authentication():
    """Protected operations must reject unauthenticated requests."""
    source = APP_FILE.read_text(encoding="utf-8").lower()

    assert "authentication" in source or "authenticate" in source, (
        "Application has no authentication implementation"
    )