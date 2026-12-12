import os

import pytest

from tests.deployed import BASE_URL, admin, client, fresh, require_deployment  # noqa: F401

require_deployment()
SHOTS = os.environ.get("ZTA_SCREENSHOT_DIR", "test-artifacts/screenshots")


@pytest.fixture(scope="session")
def browser():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        # ZTA_CHROME may point at an installed Chrome; otherwise Playwright's own
        # Chromium is used (install it once with: python -m playwright install chromium)
        path = os.environ.get("ZTA_CHROME") or None
        b = p.chromium.launch(executable_path=path, headless=True)
        yield b
        b.close()


@pytest.fixture
def page(browser):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    pg = ctx.new_page()
    pg.goto(BASE_URL + "/")
    yield pg
    ctx.close()


@pytest.fixture
def shot(request):
    os.makedirs(SHOTS, exist_ok=True)

    def take(page, name, full=False):
        page.screenshot(path=os.path.join(SHOTS, f"{name}.png"), full_page=full)
    return take


def sign_in(page, user="j_ouzif", pw="Str0ng!Passphrase", dh=0.95, lr=0.05):
    page.fill("#username", user)
    page.fill("#password", pw)
    page.eval_on_selector("#device_health", "(e,v)=>{e.value=v;e.dispatchEvent(new Event('input'))}", str(dh))
    page.eval_on_selector("#location_risk", "(e,v)=>{e.value=v;e.dispatchEvent(new Event('input'))}", str(lr))
    page.click("#login-btn")
    page.wait_for_selector("#login-result.ok, #login-result.bad")
