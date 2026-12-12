"""Module 4: Behaviour context store. Failed-login counters live in Redis
(shared across API replicas) with an in-memory fallback for local runs."""
import time
from functools import wraps


class ContextStoreUnavailable(RuntimeError):
    """Raised when Redis cannot be reached; callers must fail closed (D3)."""


def _guard(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        import redis
        try:
            return method(self, *args, **kwargs)
        except redis.RedisError as exc:
            raise ContextStoreUnavailable(str(exc)) from exc
    return wrapper


class MemoryCounter:
    def __init__(self):
        self._data: dict[str, tuple[int, float]] = {}

    def incr(self, key: str, ttl: int) -> int:
        count, expires = self._data.get(key, (0, 0))
        count = count + 1 if expires > time.time() else 1
        self._data[key] = (count, time.time() + ttl)
        return count

    def get(self, key: str) -> int:
        count, expires = self._data.get(key, (0, 0))
        return count if expires > time.time() else 0

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def ping(self) -> str:
        return "memory"


class RedisCounter:
    def __init__(self, url: str):
        import redis
        self.r = redis.Redis.from_url(url, socket_timeout=0.5)
        self.r.ping()

    @_guard
    def incr(self, key: str, ttl: int) -> int:
        pipe = self.r.pipeline()
        pipe.incr(key)
        pipe.expire(key, ttl)
        return int(pipe.execute()[0])

    @_guard
    def get(self, key: str) -> int:
        return int(self.r.get(key) or 0)

    @_guard
    def delete(self, key: str) -> None:
        self.r.delete(key)

    def ping(self) -> str:
        try:
            return "ok" if self.r.ping() else "down"
        except Exception:
            return "down"


def make_counter(url: str | None):
    return RedisCounter(url) if url else MemoryCounter()


class BehaviourMonitor:
    WINDOW_SECONDS = 900

    def __init__(self, counter, max_failed: int):
        self.counter, self.max_failed = counter, max_failed

    def anomaly_score(self, username: str) -> float:
        return round(min(1.0, self.counter.get(f"fail:{username}") / self.max_failed), 4)

    def record_failure(self, username: str) -> None:
        self.counter.incr(f"fail:{username}", self.WINDOW_SECONDS)

    def reset(self, username: str) -> None:
        self.counter.delete(f"fail:{username}")
