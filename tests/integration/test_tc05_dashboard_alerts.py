"""Test Plan ID: TC-05 — Display Dashboard Alerts."""

from pathlib import Path

DASHBOARD = (
    Path(__file__).parents[2]
    / "src"
    / "pps_central"
    / "static"
    / "index.html"
)


def test_tc05_dashboard_displays_alerts():
    """The dashboard must provide an alert display."""
    html = DASHBOARD.read_text(encoding="utf-8").lower()

    assert "alert" in html, "Dashboard has no alert display"