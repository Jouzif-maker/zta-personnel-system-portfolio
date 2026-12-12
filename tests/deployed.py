"""Shared helpers for black-box tests that run against a deployed instance.

Set ZTA_BASE_URL (for example http://localhost:8000) to enable them. Tests that
stop containers or edit the database also need ZTA_COMPOSE_DIR, the folder that
holds docker-compose.yml. Without these variables the tests are skipped, so the
CI unit/integration job is unaffected.
"""
import os
import subprocess
import time

import httpx
import pytest

BASE_URL = os.environ.get("ZTA_BASE_URL")
COMPOSE_DIR = os.environ.get("ZTA_COMPOSE_DIR")
ADMIN = {"username": "j_ouzif", "password": "Str0ng!Passphrase"}
VIEWER = {"username": "viewer01", "password": "View0nly!Pass"}
HEALTHY = {"device_health": 0.95, "location_risk": 0.05}

def require_deployment():
    if not BASE_URL:
        pytest.skip("ZTA_BASE_URL not set: deployed-system tests skipped", allow_module_level=True)


def compose(*args: str, check: bool = True) -> str:
    if not COMPOSE_DIR:
        pytest.skip("ZTA_COMPOSE_DIR not set")
    out = subprocess.run(["docker", "compose", *args], cwd=COMPOSE_DIR,
                         capture_output=True, text=True, timeout=120)
    if check and out.returncode != 0:
        raise RuntimeError(out.stderr)
    return out.stdout


def sql(statement: str) -> None:
    """Run SQL inside the API container, bypassing the API (simulated insider)."""
    code = ("import sqlite3,sys;c=sqlite3.connect('/data/zta.db');"
            "c.execute(sys.argv[1]);c.commit();c.close()")
    compose("exec", "-T", "api", "python", "-c", code, statement)


def wait_healthy(timeout: float = 60) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if httpx.get(BASE_URL + "/health", timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    raise TimeoutError("service did not become healthy")


def login(client, who=ADMIN, **context):
    return client.post("/api/auth/login", json={**who, **HEALTHY, **context})


@pytest.fixture
def client():
    with httpx.Client(base_url=BASE_URL, timeout=15) as c:
        yield c


@pytest.fixture
def admin(client):
    r = login(client)
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def reset_data() -> None:
    """Empty the tables, reseed the 60 demo records and clear Redis counters."""
    sql("DELETE FROM personnel")
    sql("DELETE FROM audit_log")
    compose("exec", "-T", "api", "python", "-m", "scripts.seed")
    compose("exec", "-T", "redis", "redis-cli", "FLUSHALL")


@pytest.fixture
def fresh():
    reset_data()
    yield
