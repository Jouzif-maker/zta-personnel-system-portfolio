from tests.conftest import login

NEW = {"employee_id": "EMP-0500", "full_name": "Nora Field", "department": "HR",
       "role": "HR Officer", "contract_type": "fixed-term", "salary": 53000}


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_login_allow_and_deny(client):
    ok = login(client)
    assert ok.status_code == 200 and ok.json()["decision"] == "ALLOW"
    # correct password, poor device, risky location, no failed logins yet:
    # 0.3*(1-0.2) + 0.2*0.9 + 0.1*0 = 0.42 >= 0.35 -> denied
    risky = login(client, dh=0.2, lr=0.9)
    assert risky.status_code == 403 and risky.json()["detail"]["risk_score"] == 0.42


def test_failed_logins_raise_behaviour_score(client):
    for _ in range(3):
        login(client, pw="wrong")
    # 3 failures / 5 = 0.6 anomaly -> 0.025 + 0.06 = 0.085, still allowed, then counter resets
    r = login(client)
    assert r.status_code == 200 and r.json()["risk_score"] == 0.085
    assert login(client).json()["risk_score"] == 0.025


def test_bad_payload_returns_422_not_500(client):
    r = client.post("/api/auth/login", json={"username": "x", "password": "y", "device_health": "high"})
    assert r.status_code == 422


def test_requires_token(client):
    assert client.get("/api/personnel").status_code == 401
    assert client.get("/api/personnel", headers={"Authorization": "Bearer abc"}).status_code == 401


def test_viewer_cannot_write(client):
    t = login(client, user="viewer01", pw="View0nly!Pass").json()["access_token"]
    h = {"Authorization": "Bearer " + t}
    assert client.get("/api/personnel", headers=h).status_code == 200
    assert client.post("/api/personnel", json=NEW, headers=h).status_code == 403


def test_create_update_and_audit_chain(client, admin_headers):
    r = client.post("/api/personnel", json=NEW, headers=admin_headers)
    assert r.status_code == 201 and r.json()["audit_seq"] == 31
    assert client.post("/api/personnel", json=NEW, headers=admin_headers).status_code == 409
    upd = client.put("/api/personnel/EMP-0500", json={**NEW, "salary": 54000}, headers=admin_headers)
    assert upd.status_code == 200
    v = client.get("/api/audit/verify", headers=admin_headers).json()
    assert v["status"] == "PASS" and v["audit_entries_checked"] == 32
    assert len(client.get("/api/audit/log?limit=5", headers=admin_headers).json()) == 5


def test_validation_errors_are_400(client, admin_headers):
    r = client.post("/api/personnel", json={**NEW, "employee_id": "bad"}, headers=admin_headers)
    assert r.status_code == 400 and "employee_id" in r.json()["detail"]["validation_errors"][0]


def test_salary_outlier_flagged(client, admin_headers):
    r = client.post("/api/personnel", json={**NEW, "salary": 250000}, headers=admin_headers)
    assert r.status_code == 201 and r.json()["anomaly_flag"] is True


def test_update_unknown_is_404(client, admin_headers):
    r = client.put("/api/personnel/EMP-9999", json={**NEW, "employee_id": "EMP-9999"}, headers=admin_headers)
    assert r.status_code == 404


def test_ui_served(client):
    assert "Zero Trust Personnel" in client.get("/").text
