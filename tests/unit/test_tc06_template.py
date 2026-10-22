"""Test Plan ID: TC-06 — Dashboard Refresh."""

from pathlib import Path

DASHBOARD = (
    Path(__file__).parents[2]
    / "src"
    / "pps_central"
    / "static"
    / "index.html"
)


def test_tc06_dashboard_refreshes_automatically():
    """Verify the dashboard schedules periodic refreshes."""
    html = DASHBOARD.read_text(encoding="utf-8")
    assert "setInterval" in html, "Automatic dashboard refresh is missing"