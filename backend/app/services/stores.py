import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Protocol
from app.core.config import settings


class RateLimiter(Protocol):
    window_seconds: int
    backend_name: str

    def is_limited(self, key: str) -> bool: ...
    def record_failure(self, key: str) -> None: ...
    def reset(self, key: str) -> None: ...
    def clear(self) -> None: ...


class TokenRevocationStore(Protocol):
    backend_name: str

    def revoke(self, jti: str, exp: int) -> None: ...
    def is_revoked(self, jti: str) -> bool: ...
    def clear(self) -> None: ...


class InMemoryRateLimiter:
    """Bounded in-memory login failure limiter used when REDIS_URL is not configured."""

    backend_name = "memory"

    def __init__(self, max_failures: int = 5, window_seconds: int = 60, max_keys: int = 10_000):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale_keys = []
        for key, recent in self._failures.items():
            while recent and recent[0] <= cutoff:
                recent.popleft()
            if not recent:
                stale_keys.append(key)
        for key in stale_keys:
            del self._failures[key]

    def _ensure_capacity(self) -> None:
        while len(self._failures) >= self.max_keys:
            oldest_key = next(iter(self._failures))
            del self._failures[oldest_key]

    def is_limited(self, key: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            self._prune(ts)
            recent = self._failures.get(key)
            return bool(recent and len(recent) >= self.max_failures)

    def record_failure(self, key: str, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        with self._lock:
            self._prune(ts)
            recent = self._failures.get(key)
            if recent is None:
                self._ensure_capacity()
                recent = deque()
                self._failures[key] = recent
            recent.append(ts)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()

    def tracked_count(self) -> int:
        with self._lock:
            return len(self._failures)


class InMemoryTokenRevocationStore:
    """Thread-safe in-memory revoked JWT store used when REDIS_URL is not configured."""

    backend_name = "memory"

    def __init__(self):
        self._lock = threading.Lock()
        self._revoked_jtis: dict[str, int] = {}

    def _prune(self, now_ts: int) -> None:
        expired = [jti for jti, exp in self._revoked_jtis.items() if exp <= now_ts]
        for jti in expired:
            del self._revoked_jtis[jti]

    def revoke(self, jti: str, exp: int) -> None:
        now_ts = int(datetime.now(timezone.utc).timestamp())
        with self._lock:
            self._prune(now_ts)
            if exp > now_ts:
                self._revoked_jtis[jti] = exp

    def is_revoked(self, jti: str) -> bool:
        now_ts = int(datetime.now(timezone.utc).timestamp())
        with self._lock:
            self._prune(now_ts)
            return jti in self._revoked_jtis

    def clear(self) -> None:
        with self._lock:
            self._revoked_jtis.clear()


class RedisRateLimiter:
    """Sliding-window Redis login rate limiter shared across workers."""

    backend_name = "redis"

    def __init__(self, redis_client, max_failures: int = 5, window_seconds: int = 60, prefix: str = "ss:rl:login:"):
        self.client = redis_client
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.prefix = prefix

    def _key(self, key: str) -> str:
        return f"{self.prefix}{key}"

    def is_limited(self, key: str) -> bool:
        rkey = self._key(key)
        now = time.time()
        pipe = self.client.pipeline()
        pipe.zremrangebyscore(rkey, "-inf", now - self.window_seconds)
        pipe.zcard(rkey)
        _, count = pipe.execute()
        return int(count) >= self.max_failures

    def record_failure(self, key: str) -> None:
        rkey = self._key(key)
        now = time.time()
        member = f"{now:.6f}:{time.monotonic_ns()}"
        pipe = self.client.pipeline()
        pipe.zremrangebyscore(rkey, "-inf", now - self.window_seconds)
        pipe.zadd(rkey, {member: now})
        pipe.expire(rkey, self.window_seconds)
        pipe.execute()

    def reset(self, key: str) -> None:
        self.client.delete(self._key(key))

    def clear(self) -> None:
        keys = list(self.client.scan_iter(match=f"{self.prefix}*"))
        if keys:
            self.client.delete(*keys)


class RedisTokenRevocationStore:
    """Redis-backed JWT jti denylist with automatic TTL expiry."""

    backend_name = "redis"

    def __init__(self, redis_client, prefix: str = "ss:jwt:revoked:"):
        self.client = redis_client
        self.prefix = prefix

    def _key(self, jti: str) -> str:
        return f"{self.prefix}{jti}"

    def revoke(self, jti: str, exp: int) -> None:
        ttl = exp - int(datetime.now(timezone.utc).timestamp())
        if ttl > 0:
            self.client.setex(self._key(jti), ttl, "1")

    def is_revoked(self, jti: str) -> bool:
        return bool(self.client.exists(self._key(jti)))

    def clear(self) -> None:
        keys = list(self.client.scan_iter(match=f"{self.prefix}*"))
        if keys:
            self.client.delete(*keys)


def build_stores(redis_url: str) -> tuple[RateLimiter, TokenRevocationStore]:
    if redis_url:
        import redis
        client = redis.Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)
        return RedisRateLimiter(client), RedisTokenRevocationStore(client)
    return InMemoryRateLimiter(), InMemoryTokenRevocationStore()


rate_limiter, token_store = build_stores(settings.redis_url)
