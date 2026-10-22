
"""Test Plan ID: TC-06 — Dashboard Refresh.

The current dashboard has no live refresh implementation.
This test records that missing requirement as an expected failure.
"""

from pathlib import Path

DASHBOARD = (
    Path(__file__).parents[2]
    / "src"
    / "pps_central"
    / "static"
    / "index.html"
)


def test_tc06_dashboard_refreshes_automatically():
    """The dashboard must implement periodic live updates."""
    html = DASHBOARD.read_text(encoding="utf-8")

    assert "setInterval" in html, "Dashboard must schedule periodic refreshes"
