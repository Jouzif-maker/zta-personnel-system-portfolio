import pytest

from app.config import load_settings
from app.context import BehaviourMonitor, MemoryCounter, RedisCounter


def test_settings_require_long_secret(monkeypatch):
    monkeypatch.setenv("ZTA_SECRET_KEY", "short")
    with pytest.raises(RuntimeError):
        load_settings()
    monkeypatch.setenv("ZTA_SECRET_KEY", "x" * 40)
    monkeypatch.setenv("ZTA_RISK_THRESHOLD", "0.3")
    assert load_settings().risk_threshold == 0.3


@pytest.mark.parametrize("make", [MemoryCounter, lambda: RedisCounter("redis://localhost:6379/15")])
def test_behaviour_monitor(make):
    try:
        counter = make()
    except Exception:
        pytest.skip("Redis not available")
    m = BehaviourMonitor(counter, max_failed=5)
    m.reset("bob")
    for _ in range(2):
        m.record_failure("bob")
    assert m.anomaly_score("bob") == 0.4
    m.reset("bob")
    assert m.anomaly_score("bob") == 0.0
