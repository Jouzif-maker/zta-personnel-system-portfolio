"""Unit 7 integration tests (IT-12 to IT-17): modules wired together in one
process through FastAPI's TestClient. IT-01 to IT-11 are in test_api.py."""
import dataclasses
import sqlite3

from fastapi.testclient import TestClient

from app.main import create_app
from scripts.seed import seed
from tests.conftest import login

NEW = {"employee_id": "EMP-0600", "full_name": "Ravi Patel", "department": "Engineering",
       "role": "Software Engineer", "contract_type": "permanent", "salary": 70000}


def test_it12_wrong_password_never_gets_token_even_if_threshold_misconfigured(settings):
    app = create_app(dataclasses.replace(settings, risk_threshold=0.6))
    seed(app.state.db, n=5)
    c = TestClient(app)
    r = login(c, pw="not-the-password")
    assert r.status_code == 403 and "access_token" not in r.text


def test_it13_deleted_record_is_reported(client, admin_headers, settings):
    con = sqlite3.connect(settings.db_path)
    con.execute("DELETE FROM personnel WHERE employee_id='EMP-0007'")
    con.commit()
    con.close()
    v = client.get("/api/audit/verify", headers=admin_headers).json()
    assert v["status"] == "FAIL" and v.get("missing_records") == ["EMP-0007"]


def test_it14_audit_log_limit_validated(client, admin_headers):
    for bad in (0, -5, 501):
        assert client.get(f"/api/audit/log?limit={bad}", headers=admin_headers).status_code == 422
    assert len(client.get("/api/audit/log?limit=500", headers=admin_headers).json()) == 30


def test_it15_oversized_fields_rejected(client, admin_headers):
    r = client.post("/api/personnel", json={**NEW, "full_name": "A" * 5000}, headers=admin_headers)
    assert r.status_code == 422


def test_it16_names_with_markup_rejected(client, admin_headers):
    for field in ("full_name", "role"):
        r = client.post("/api/personnel", json={**NEW, field: "<script>x</script>"}, headers=admin_headers)
        assert r.status_code == 400
    ok = client.post("/api/personnel", json={**NEW, "full_name": "Siobhán O'Neil-Kim Jr."},
                     headers=admin_headers)
    assert ok.status_code == 201


def test_it17_security_headers_on_every_response(client):
    for path in ("/", "/health", "/static/app.js"):
        h = client.get(path).headers
        assert "default-src 'self'" in h["content-security-policy"]
        assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
