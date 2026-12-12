"""Unit 7 acceptance tests (AT-xx). Each test is one user story or requirement,
run in a real headless Chrome browser (Playwright) or over HTTP against the
Docker deployment. Screenshots are saved to test-artifacts/screenshots/."""
import statistics
import time

import httpx
import pytest

from tests.acceptance.conftest import sign_in
from tests.deployed import ADMIN, BASE_URL, sql

pytestmark = pytest.mark.usefixtures("fresh")


def fill_record(page, **f):
    page.fill("#f-employee_id", f["employee_id"])
    page.fill("#f-full_name", f["full_name"])
    page.select_option("#f-department", f["department"])
    page.fill("#f-role", f["role"])
    page.select_option("#f-contract_type", f["contract_type"])
    page.fill("#f-salary", str(f["salary"]))
    page.click("#save-btn")
    page.wait_for_selector("#save-result.ok, #save-result.bad, #save-result.warn")


def test_at01_hr_admin_signs_in_and_sees_records(page, shot):
    """FR-1, FR-4: an HR administrator on a healthy device is let in and sees all records."""
    sign_in(page)
    assert "Access granted" in page.inner_text("#login-result")
    page.wait_for_selector("#rows tr")
    assert page.locator("#rows tr").count() == 60
    assert page.inner_text("#who") == "j_ouzif (hr_admin)"
    shot(page, "AT01_admin_signed_in")


def test_at02_risky_context_denied_with_reason(page, shot):
    """FR-1: a correct password from a weak device in a risky place is refused, with a reason."""
    sign_in(page, dh=0.2, lr=0.9)
    text = page.inner_text("#login-result")
    assert "Access denied" in text and "0.4200" in text
    assert page.locator("#app").is_hidden()
    shot(page, "AT02_risky_login_denied")


def test_at03_stolen_password_moderate_context_denied(client):
    """Unit 6 recommendation: a stolen password from an ordinary laptop in a moderately
    risky place (device 0.60, location 0.50, risk 0.22) must be denied."""
    r = client.post("/api/auth/login", json={**ADMIN, "device_health": 0.60, "location_risk": 0.50})
    assert r.status_code == 403, f"allowed with risk {r.json().get('risk_score')}"


def test_at04_admin_adds_valid_record(page, shot):
    """FR-2, FR-3: a valid record is saved, hashed and shown in the table."""
    sign_in(page)
    fill_record(page, employee_id="EMP-0701", full_name="Lena Okafor", department="HR",
                role="HR Officer", contract_type="fixed-term", salary=53500)
    assert "Saved EMP-0701" in page.inner_text("#save-result")
    page.wait_for_selector('tr[data-id="EMP-0701"]')
    assert page.locator("#rows tr").count() == 61
    shot(page, "AT04_record_saved", full=True)


def test_at05_invalid_record_lists_every_error(page, shot):
    """FR-2: an invalid record is refused and every rule violation is listed."""
    sign_in(page)
    fill_record(page, employee_id="123", full_name="Al", department="HR", role="HR Officer",
                contract_type="permanent", salary=-10)
    assert page.locator("#save-result li").count() == 3
    shot(page, "AT05_validation_errors")


def test_at06_unusual_salary_flagged(page, shot):
    """Audit module: an unusual salary is saved but flagged for human review."""
    sign_in(page)
    fill_record(page, employee_id="EMP-0702", full_name="Omar Haddad", department="HR",
                role="HR Officer", contract_type="permanent", salary=150000)
    assert "Flagged for review" in page.inner_text("#save-result")
    shot(page, "AT06_salary_flagged")


def test_at07_integrity_check_names_tampered_row(page, shot):
    """FR-3: after an insider edits the database, the check fails and highlights the row."""
    sign_in(page)
    page.click("#verify-btn")
    page.wait_for_selector("#verify-result.ok")
    sql("UPDATE personnel SET salary = 99000 WHERE employee_id = 'EMP-0012'")
    page.click("#verify-btn")
    page.wait_for_selector("#verify-result.bad")
    assert "EMP-0012" in page.inner_text("#verify-result")
    assert page.locator('tr.flag[data-id="EMP-0012"]').count() == 1
    page.locator('tr[data-id="EMP-0012"]').scroll_into_view_if_needed()
    shot(page, "AT07_tamper_highlighted")


def test_at08_viewer_can_read_but_not_write(page, shot):
    """FR-4: a viewer can see records but cannot change them."""
    sign_in(page, user="viewer01", pw="View0nly!Pass")
    page.wait_for_selector("#rows tr")
    fill_record(page, employee_id="EMP-0703", full_name="Ines Silva", department="Sales",
                role="Account Manager", contract_type="contractor", salary=50000)
    assert "403" in page.inner_text("#save-result")
    shot(page, "AT08_viewer_refused")


def test_at09_markup_in_stored_data_is_not_executed(page, shot):
    """Security: markup written straight into the database is shown as text, never run."""
    sql("INSERT INTO personnel VALUES ('EMP-0999', '<img src=x onerror=\"window.__xss=1\">', "
        "'Sales', '<b>Boss</b>', 'permanent', 50000, 'x', '2026-11-29')")
    sign_in(page)
    page.wait_for_selector('tr[data-id="EMP-0999"]')
    time.sleep(0.5)
    assert page.evaluate("window.__xss") is None, "injected script ran in the browser"
    assert "<img" in page.inner_text('tr[data-id="EMP-0999"]')
    shot(page, "AT09_markup_shown_as_text")


def test_at10_response_time_requirement():
    """NFR-1: p95 latency of login and record reads stays under 200 ms (n = 50 each)."""
    def p95(ms):
        return sorted(ms)[int(0.95 * (len(ms) - 1))]

    with httpx.Client(base_url=BASE_URL) as c:
        login_ms, read_ms = [], []
        for _ in range(50):
            t = time.perf_counter()
            r = c.post("/api/auth/login", json={**ADMIN, "device_health": 0.95, "location_risk": 0.05})
            login_ms.append((time.perf_counter() - t) * 1000)
        h = {"Authorization": "Bearer " + r.json()["access_token"]}
        for _ in range(50):
            t = time.perf_counter()
            c.get("/api/personnel", headers=h)
            read_ms.append((time.perf_counter() - t) * 1000)
    print(f"\nNFR-1 login p95={p95(login_ms):.1f} ms mean={statistics.mean(login_ms):.1f} ms; "
          f"read p95={p95(read_ms):.1f} ms mean={statistics.mean(read_ms):.1f} ms")
    assert p95(login_ms) < 200 and p95(read_ms) < 200
