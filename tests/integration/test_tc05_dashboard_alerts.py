"""Test Plan ID: TC-05 — Display Dashboard Alerts."""

from pathlib import Path

import pytest

DASHBOARD = (
    Path(__file__).parents[2]
    / "src"
    / "pps_central"
    / "static"
    / "index.html"
)


@pytest.mark.xfail(
    strict=True,
    reason="TC-05 blocked: dashboard alert display is not implemented",
)
def test_tc05_dashboard_displays_alerts():
    """The dashboard must provide an alert display."""
    html = DASHBOARD.read_text(encoding="utf-8").lower()

    assert "alert" in html, "Dashboard has no alert display"