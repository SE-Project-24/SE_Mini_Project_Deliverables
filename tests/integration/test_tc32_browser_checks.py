"""NTC-07 / NFR-08: the dashboard works in real browsers at widths of 360 px and above (#32, #77).

Each test run starts its own central service on a free local port with a known Admin
account, signs in through the login form, and then checks the dashboard. Set
PLAYWRIGHT_BROWSER to chromium (default), firefox or msedge. Tests are skipped, not
failed, when that browser is not installed.
"""

import os
import socket
import threading
import time

import pytest
import uvicorn

from pps_central.app import create_app

playwright_api = pytest.importorskip("playwright.sync_api")
expect = playwright_api.expect

BROWSER = os.getenv("PLAYWRIGHT_BROWSER", "chromium")
USERNAME, PASSWORD = "ntc07-admin", "Ntc07-Browser-Pass!"
WIDTHS = [360, 390, 768, 1280]
SECTIONS = ["Capture by Network Interface", "Agents", "Alerts", "Recent Sessions (Last 50)"]


@pytest.fixture(scope="module")
def dashboard_url(tmp_path_factory):
    app = create_app(results_root=tmp_path_factory.mktemp("ntc07"))
    app.state.auth_manager.create_user(USERNAME, PASSWORD, "Admin")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "dashboard test server did not start"
    yield f"http://127.0.0.1:{port}/"
    server.should_exit = True
    thread.join(timeout=10)


@pytest.fixture(scope="module")
def browser():
    with playwright_api.sync_playwright() as p:
        try:
            if BROWSER == "msedge":
                instance = p.chromium.launch(channel="msedge")
            elif BROWSER in ("chromium", "firefox"):
                instance = getattr(p, BROWSER).launch()
            else:
                pytest.skip(f"unsupported browser: {BROWSER}")
        except playwright_api.Error as exc:
            pytest.skip(f"{BROWSER} is not installed: {exc.message.splitlines()[0]}")
        yield instance
        instance.close()


@pytest.fixture
def page(browser):
    context = browser.new_context(viewport={"width": 1280, "height": 900})
    yield context.new_page()
    context.close()


def sign_in(page, url):
    page.goto(url)
    page.fill("#login-username", USERNAME)
    page.fill("#login-password", PASSWORD)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard")).to_be_visible()


def test_login_page_is_shown_first(page, dashboard_url):
    page.goto(dashboard_url)
    expect(page.locator("#login-form")).to_be_visible()
    expect(page.locator("#dashboard")).to_be_hidden()


def test_wrong_password_shows_an_error(page, dashboard_url):
    page.goto(dashboard_url)
    page.fill("#login-username", USERNAME)
    page.fill("#login-password", "wrong-password")
    page.click("#login-form button[type=submit]")
    expect(page.locator("#login-message")).not_to_be_empty()
    expect(page.locator("#dashboard")).to_be_hidden()


@pytest.mark.parametrize("width", WIDTHS)
def test_dashboard_usable_at_supported_widths(page, dashboard_url, width):
    page.set_viewport_size({"width": width, "height": 900})
    sign_in(page, dashboard_url)

    for section in SECTIONS:
        expect(page.get_by_role("heading", name=section)).to_be_visible()
    expect(page.get_by_role("button", name="Refresh Dashboard")).to_be_visible()
    # Wide tables scroll inside their own container; the page itself must not scroll sideways.
    overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
    assert overflow <= 1, f"page is {overflow}px wider than a {width}px screen"


def test_dashboard_refreshes_on_its_own(page, dashboard_url):
    sign_in(page, dashboard_url)
    updated = page.locator("#updated")
    expect(updated).not_to_have_text("never")
    first = updated.inner_text()
    # FR-11: the live view refreshes at least every 5 seconds without user action.
    expect(updated).not_to_have_text(first, timeout=7000)


def test_sign_out_returns_to_login(page, dashboard_url):
    sign_in(page, dashboard_url)
    page.click("#logout")
    expect(page.locator("#login-form")).to_be_visible()
    expect(page.locator("#dashboard")).to_be_hidden()
