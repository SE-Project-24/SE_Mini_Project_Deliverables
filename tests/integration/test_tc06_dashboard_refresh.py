
"""Test Plan ID: TC-06 — Dashboard Refresh.

Implemented in #15: the dashboard refreshes every 5 seconds.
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
