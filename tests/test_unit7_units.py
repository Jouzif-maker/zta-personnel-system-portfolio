"""Unit tests added in Unit 7 for the defect fixes (D3, D4, D8)."""
import pytest
import redis
from fastapi.testclient import TestClient

from app import audit
from app.config import load_settings
from app.context import ContextStoreUnavailable, RedisCounter
from app.main import create_app
from scripts.seed import seed
from tests.conftest import login
from tests.test_audit import GOOD


class DeadRedis:
    def __getattr__(self, name):
        def fail(*a, **k):
            raise redis.ConnectionError("connection refused")
        return fail


def dead_counter():
    c = RedisCounter.__new__(RedisCounter)
    c.r = DeadRedis()
    return c


def test_name_and_role_rules():
    assert audit.validate_record({**GOOD, "full_name": "Siobhán O'Neil-Kim Jr."}) == []
    assert len(audit.validate_record({**GOOD, "full_name": "<b>Eve</b>"})) == 1
    assert len(audit.validate_record({**GOOD, "role": "R&D Lead (Payroll/HR)"})) == 0
    assert len(audit.validate_record({**GOOD, "role": "<i>"})) == 1


def test_redis_errors_become_context_store_unavailable():
    c = dead_counter()
    for call in (lambda: c.get("k"), lambda: c.incr("k", 5), lambda: c.delete("k")):
        with pytest.raises(ContextStoreUnavailable):
            call()
    assert c.ping() == "down"


def test_login_and_health_return_503_when_store_down(settings, monkeypatch):
    monkeypatch.setattr("app.main.make_counter", lambda url: dead_counter())
    app = create_app(settings)
    seed(app.state.db, n=5)
    c = TestClient(app)
    r = login(c)
    assert r.status_code == 503 and r.json()["detail"]["decision"] == "DENY"
    assert c.get("/health").status_code == 503


def test_default_threshold_is_020(monkeypatch):
    monkeypatch.setenv("ZTA_SECRET_KEY", "y" * 40)
    monkeypatch.delenv("ZTA_RISK_THRESHOLD", raising=False)
    assert load_settings().risk_threshold == 0.20
