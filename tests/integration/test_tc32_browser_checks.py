
import os

import pytest
from playwright.sync_api import Page, expect, sync_playwright

DASHBOARD_URL = "http://127.0.0.1:8000"
BROWSER = os.getenv("PLAYWRIGHT_BROWSER", "chromium")


@pytest.fixture
def browser_page():
    with sync_playwright() as playwright:
        browser_type = getattr(playwright, BROWSER)
        browser = browser_type.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        yield page
        browser.close()


@pytest.mark.parametrize("width", [360, 390, 768, 1280])
def test_dashboard_layout_at_supported_widths(browser_page: Page, width: int):
    browser_page.set_viewport_size({"width": width, "height": 900})
    browser_page.goto(DASHBOARD_URL)

    expect(browser_page.get_by_role("heading", name="Pocket Packet Sniffer")).to_be_visible()
    expect(browser_page.get_by_role("heading", name="Alerts")).to_be_visible()
    expect(browser_page.get_by_role("heading", name="Recent Sessions (Last 50)")).to_be_visible()
    expect(browser_page.get_by_role("button", name="Refresh Dashboard")).to_be_visible()


def test_dashboard_refresh_button_works(browser_page: Page):
    browser_page.goto(DASHBOARD_URL)
    browser_page.get_by_role("button", name="Refresh Dashboard").click()
    expect(browser_page.locator("#updated")).not_to_have_text("never")
