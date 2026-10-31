
"""Cross-browser dashboard usability checks."""

import os
from urllib.error import URLError
from urllib.request import urlopen

import pytest
from playwright.sync_api import (
    Error as PlaywrightError,
)
from playwright.sync_api import (
    Page,
    expect,
    sync_playwright,
)

DASHBOARD_URL = os.getenv("DASHBOARD_URL", "http://127.0.0.1:8000")
BROWSER = os.getenv("PLAYWRIGHT_BROWSER", "chromium")


@pytest.fixture
def browser_page():
    try:
        with urlopen(DASHBOARD_URL, timeout=3):
            pass
    except (URLError, TimeoutError, OSError):
        pytest.skip("Dashboard server is unavailable")

    with sync_playwright() as playwright:
        try:
            if BROWSER == "msedge":
                browser = playwright.chromium.launch(channel="msedge")
            elif BROWSER == "chromium":
                browser = playwright.chromium.launch()
            elif BROWSER == "firefox":
                browser = playwright.firefox.launch()
            else:
                pytest.skip(f"Unsupported browser: {BROWSER}")
        except (PlaywrightError, OSError) as exc:
            pytest.skip(f"Browser is unavailable: {exc}")

        try:
            page = browser.new_page(
                viewport={"width": 1280, "height": 900}
            )
            yield page
        finally:
            browser.close()


@pytest.mark.parametrize("width", [360, 390, 768, 1280])
def test_dashboard_layout_at_supported_widths(
    browser_page: Page, width: int
):
    browser_page.set_viewport_size(
        {"width": width, "height": 900}
    )
    browser_page.goto(DASHBOARD_URL)

    expect(
        browser_page.get_by_role(
            "heading", name="Pocket Packet Sniffer"
        )
    ).to_be_visible()

    expect(
        browser_page.get_by_role("heading", name="Alerts")
    ).to_be_visible()

    expect(
        browser_page.get_by_role(
            "heading", name="Recent Sessions (Last 50)"
        )
    ).to_be_visible()

    expect(
        browser_page.get_by_role(
            "button", name="Refresh Dashboard"
        )
    ).to_be_visible()


def test_dashboard_refresh_button_works(browser_page: Page):
    browser_page.goto(DASHBOARD_URL)

    button = browser_page.get_by_role(
        "button", name="Refresh Dashboard"
    )

    expect(button).to_be_visible()
    button.click()

    expect(
        browser_page.locator("#updated")
    ).not_to_have_text("never")
