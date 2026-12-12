import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.main import create_app
from scripts.seed import seed

SECRET = "test-secret-key-that-is-long-enough-123456"


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key=SECRET, db_path=str(tmp_path / "test.db"), redis_url=None,
                    risk_threshold=0.35, token_ttl_minutes=15, max_failed_logins=5,
                    zscore_threshold=3.0, log_level="WARNING")


@pytest.fixture
def client(settings):
    app = create_app(settings)
    seed(app.state.db, n=30)
    return TestClient(app)


def login(client, user="j_ouzif", pw="Str0ng!Passphrase", dh=0.95, lr=0.05):
    return client.post("/api/auth/login", json={"username": user, "password": pw,
                                                "device_health": dh, "location_risk": lr})


@pytest.fixture
def admin_headers(client):
    return {"Authorization": "Bearer " + login(client).json()["access_token"]}
