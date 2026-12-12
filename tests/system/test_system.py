"""Unit 7 system tests (ST-xx): black-box tests over HTTP against the Docker
Compose deployment (two uvicorn workers + Redis 7 + SQLite on a named volume)."""
import os
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest

from tests.deployed import ADMIN, BASE_URL, VIEWER, compose, login, sql, wait_healthy

pytestmark = pytest.mark.usefixtures("fresh")

NEW = {"employee_id": "EMP-0700", "full_name": "Grace Mensah", "department": "Finance",
       "role": "Payroll Analyst", "contract_type": "permanent", "salary": 61500}


def test_st01_health_reports_version_and_redis(client):
    body = client.get("/health").json()
    assert body["status"] == "ok" and body["context_store"] == "ok"


def test_st02_end_to_end_hr_workflow(client, admin):
    assert len(client.get("/api/personnel", headers=admin).json()) == 60
    r = client.post("/api/personnel", json=NEW, headers=admin)
    assert r.status_code == 201 and r.json()["audit_seq"] == 61
    r = client.put("/api/personnel/EMP-0700", json={**NEW, "salary": 63000}, headers=admin)
    assert r.status_code == 200 and r.json()["audit_seq"] == 62
    assert client.get("/api/audit/verify", headers=admin).json()["status"] == "PASS"
    last = client.get("/api/audit/log?limit=2", headers=admin).json()
    assert [(e["action"], e["actor"]) for e in last] == [("CREATE", "j_ouzif"), ("UPDATE", "j_ouzif")]


def test_st03_behaviour_score_shared_across_workers():
    # every request on a new connection, so the two workers both serve some of them
    for _ in range(3):
        r = httpx.post(BASE_URL + "/api/auth/login",
                       json={**ADMIN, "password": "wrong", "device_health": 0.95, "location_risk": 0.05})
        assert r.status_code == 403
    r = httpx.post(BASE_URL + "/api/auth/login", json={**ADMIN, "device_health": 0.95, "location_risk": 0.05})
    assert r.status_code == 200 and r.json()["risk_score"] == 0.085   # 0.025 + 0.1 * 3/5


def test_st04_concurrent_writes_keep_chain_intact(admin):
    def create(i):
        rec = {**NEW, "employee_id": f"EMP-{800 + i:04d}", "salary": 60000 + i}
        return httpx.post(BASE_URL + "/api/personnel", json=rec, headers=admin, timeout=15)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(create, range(40)))
    assert all(r.status_code == 201 for r in results)
    seqs = sorted(r.json()["audit_seq"] for r in results)
    assert seqs == list(range(61, 101))                   # no gaps, no duplicates
    v = httpx.get(BASE_URL + "/api/audit/verify", headers=admin).json()
    assert v["status"] == "PASS" and v["audit_entries_checked"] == 100


def test_st05_token_attacks_rejected(client):
    def call(token):
        return client.get("/api/personnel", headers={"Authorization": f"Bearer {token}"}).status_code

    now = datetime.now(timezone.utc)
    claims = {"sub": "j_ouzif", "role": "hr_admin", "iat": now, "exp": now + timedelta(minutes=5)}
    unsigned = jwt.encode(claims, key=None, algorithm="none")
    forged = jwt.encode(claims, "an-attacker-guessed-key-0123456789abcdef", algorithm="HS256")
    # signed with the real key (when supplied) so only the expiry is wrong
    real_key = os.environ.get("ZTA_SECRET_KEY", "x" * 40)
    expired = jwt.encode({**claims, "iat": now - timedelta(minutes=16),
                          "exp": now - timedelta(seconds=1)}, real_key, algorithm="HS256")
    assert call(unsigned) == 401 and call(forged) == 401 and call(expired) == 401
    viewer = login(client, VIEWER).json()["access_token"]
    assert client.post("/api/personnel", json=NEW,
                       headers={"Authorization": f"Bearer {viewer}"}).status_code == 403


def test_st06_login_timing_does_not_reveal_usernames(client):
    # interleave the two kinds of request so that background drift affects both
    # equally, then compare medians; a gap of more than 25 ms would leak information
    known, unknown = [], []
    for _ in range(15):
        for user, bucket in (("j_ouzif", known), ("no_such_user", unknown)):
            t = time.perf_counter()
            client.post("/api/auth/login", json={"username": user, "password": "wrong-pass",
                                                 "device_health": 0.95, "location_risk": 0.05})
            bucket.append((time.perf_counter() - t) * 1000)
    gap = abs(statistics.median(known) - statistics.median(unknown))
    assert gap < 25, (statistics.median(known), statistics.median(unknown))

def test_st07_insider_tampering_detected(client, admin):
    sql("UPDATE personnel SET salary = 99000 WHERE employee_id = 'EMP-0012'")
    sql("DELETE FROM personnel WHERE employee_id = 'EMP-0020'")
    sql("UPDATE audit_log SET actor = 'ghost' WHERE seq = 5")
    v = client.get("/api/audit/verify", headers=admin).json()
    assert v["status"] == "FAIL"
    assert v["broken_chain_links"] == [5]
    assert "EMP-0012" in v["tampered_records"]
    assert "EMP-0020" in v.get("missing_records", []), "deleted record was not reported"


def test_st08_data_survives_container_restart(client, admin):
    client.post("/api/personnel", json=NEW, headers=admin)
    compose("restart", "api")
    wait_healthy()
    with httpx.Client(base_url=BASE_URL) as c:
        h = {"Authorization": "Bearer " + login(c).json()["access_token"]}
        ids = [r["employee_id"] for r in c.get("/api/personnel", headers=h).json()]
        assert "EMP-0700" in ids and len(ids) == 61
        assert c.get("/api/audit/verify", headers=h).json()["status"] == "PASS"


def test_st09_redis_outage_fails_closed_with_503(client):
    compose("stop", "redis")
    try:
        r = client.post("/api/auth/login", json={**ADMIN, "device_health": 0.95, "location_risk": 0.05})
        assert r.status_code == 503, f"got {r.status_code}"
        assert "access_token" not in r.text
        h = client.get("/health")
        assert h.status_code == 503 and h.json()["context_store"] == "down"
    finally:
        compose("start", "redis")
        time.sleep(3)
    assert login(client).status_code == 200                # recovers without a restart


def test_st10_markup_in_names_rejected(client, admin):
    payload = {**NEW, "full_name": '<img src=x onerror="alert(1)">'}
    r = client.post("/api/personnel", json=payload, headers=admin)
    assert r.status_code == 400, f"got {r.status_code}"


def test_st11_security_headers_present(client):
    h = client.get("/").headers
    assert "default-src 'self'" in h.get("content-security-policy", "")
    assert h.get("x-content-type-options") == "nosniff"
    assert h.get("x-frame-options") == "DENY"


def test_st12_audit_log_limit_is_bounded(client, admin):
    for bad in (0, -1, 100000):
        assert client.get(f"/api/audit/log?limit={bad}", headers=admin).status_code == 422


@pytest.mark.xfail(reason="KNOWN LIMITATION L1: no lockout or rate limit; deferred to v1.2", strict=True)
def test_st13_password_guessing_is_throttled(client):
    for _ in range(10):
        client.post("/api/auth/login", json={**ADMIN, "password": "guess",
                                             "device_health": 0.95, "location_risk": 0.05})
    assert login(client).status_code in (403, 429)
