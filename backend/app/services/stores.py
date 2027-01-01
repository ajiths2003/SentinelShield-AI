import threading
import time
from collections import deque
from datetime import datetime, timezone
import logging
import uuid
from typing import Protocol
from app.core.config import settings

logger = logging.getLogger(__name__)


class TokenStoreUnavailable(RuntimeError):
    """Raised when Redis-backed token revocation state cannot be trusted."""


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
        self.fallback = InMemoryRateLimiter(max_failures, window_seconds)
        self._redis_available = True
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.prefix = prefix

    def _key(self, key: str) -> str:
        return f"{self.prefix}{key}"

    def is_limited(self, key: str) -> bool:
        if not self._redis_available:
            return self.fallback.is_limited(key)
        rkey = self._key(key)
        now = time.time()
        try:
            pipe = self.client.pipeline()
            pipe.zremrangebyscore(rkey, "-inf", now - self.window_seconds)
            pipe.zcard(rkey)
            _, count = pipe.execute()
            return int(count) >= self.max_failures
        except Exception:
            self._fallback_to_memory("login rate limiter")
            return self.fallback.is_limited(key)

    def record_failure(self, key: str) -> None:
        if not self._redis_available:
            self.fallback.record_failure(key)
            return
        rkey = self._key(key)
        now = time.time()
        member = f"{now:.6f}:{uuid.uuid4().hex}"
        try:
            pipe = self.client.pipeline()
            pipe.zremrangebyscore(rkey, "-inf", now - self.window_seconds)
            pipe.zadd(rkey, {member: now})
            pipe.expire(rkey, self.window_seconds)
            pipe.execute()
        except Exception:
            self._fallback_to_memory("login rate limiter")
            self.fallback.record_failure(key)

    def reset(self, key: str) -> None:
        self.fallback.reset(key)
        if self._redis_available:
            try:
                self.client.delete(self._key(key))
            except Exception:
                self._fallback_to_memory("login rate limiter")

    def clear(self) -> None:
        self.fallback.clear()
        if self._redis_available:
            try:
                keys = list(self.client.scan_iter(match=f"{self.prefix}*"))
                if keys:
                    self.client.delete(*keys)
            except Exception:
                self._fallback_to_memory("login rate limiter")

    @property
    def backend_name(self) -> str:
        return "redis" if self._redis_available else "memory_fallback"

    def _fallback_to_memory(self, store_name: str) -> None:
        if self._redis_available:
            logger.warning("Redis unavailable for %s; using process-local fallback", store_name)
            self._redis_available = False


class RedisTokenRevocationStore:
    """Redis-backed JWT jti denylist with automatic TTL expiry."""

    backend_name = "redis"

    def __init__(self, redis_client, prefix: str = "ss:jwt:revoked:"):
        self.client = redis_client
        self.prefix = prefix
        self._fallback = InMemoryTokenRevocationStore()
        self._redis_available = True

    def _key(self, jti: str) -> str:
        return f"{self.prefix}{jti}"

    def revoke(self, jti: str, exp: int) -> None:
        if not self._redis_available:
            self._fallback.revoke(jti, exp)
            return
        ttl = exp - int(datetime.now(timezone.utc).timestamp())
        if ttl > 0:
            try:
                self.client.setex(self._key(jti), ttl, "1")
            except Exception:
                self._fallback_to_memory()
                self._fallback.revoke(jti, exp)

    def is_revoked(self, jti: str) -> bool:
        if not self._redis_available:
            raise TokenStoreUnavailable("Redis token revocation state is unavailable")
        try:
            return bool(self.client.exists(self._key(jti)))
        except Exception:
            self._fallback_to_memory()
            raise TokenStoreUnavailable("Redis token revocation state is unavailable") from None

    def clear(self) -> None:
        self._fallback.clear()
        if self._redis_available:
            try:
                keys = list(self.client.scan_iter(match=f"{self.prefix}*"))
                if keys:
                    self.client.delete(*keys)
            except Exception:
                self._fallback_to_memory()

    @property
    def backend_name(self) -> str:
        return "redis" if self._redis_available else "memory_fallback"

    def _fallback_to_memory(self) -> None:
        if self._redis_available:
            logger.warning("Redis unavailable for JWT revocation; using process-local fallback")
            self._redis_available = False


class InMemoryTrafficCounters:
    backend_name = "memory"

    def __init__(self, window_seconds: int = 60):
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[int, dict] = {}

    def record(self, client_ip: str, status_code: int, bytes_in: int, duration_ms: float, simulated: bool, now_ts: float) -> None:
        second = int(now_ts)
        with self._lock:
            bucket = self._buckets.setdefault(
                second,
                {"requests": 0, "errors": 0, "bytes_in": 0, "latency_sum_ms": 0.0, "ips": set(), "synthetic": 0},
            )
            bucket["requests"] += 1
            bucket["errors"] += int(status_code >= 400)
            bucket["bytes_in"] += bytes_in
            bucket["latency_sum_ms"] += duration_ms
            bucket["ips"].add(client_ip)
            bucket["synthetic"] += int(simulated)
            cutoff = second - self.window_seconds + 1
            self._buckets = {key: value for key, value in self._buckets.items() if key >= cutoff}

    def snapshot(self, now_ts: float) -> dict:
        now_sec = int(now_ts)
        start_sec = now_sec - self.window_seconds + 1
        with self._lock:
            buckets = [self._buckets.get(sec, {}) for sec in range(start_sec, now_sec + 1)]
            series = [
                {
                    "requests": row.get("requests", 0),
                    "errors": row.get("errors", 0),
                    "unique_ips": len(row.get("ips", ())),
                    "bytes_in": row.get("bytes_in", 0),
                    "avg_latency_ms": round(row.get("latency_sum_ms", 0.0) / row["requests"], 2) if row.get("requests") else 0.0,
                }
                for row in buckets
            ]
            total = sum(row.get("requests", 0) for row in buckets)
            errors = sum(row.get("errors", 0) for row in buckets)
            all_ips = set().union(*(row.get("ips", set()) for row in buckets))
            return {
                "total_requests_window": total,
                "error_count": errors,
                "bytes_in_total": sum(row.get("bytes_in", 0) for row in buckets),
                "synthetic_requests_window": sum(row.get("synthetic", 0) for row in buckets),
                "unique_ips": len(all_ips),
                "series": series,
            }

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()


class RedisTrafficCounters:
    backend_name = "redis"

    def __init__(self, redis_client, window_seconds: int = 60, prefix: str = "ss:traffic:"):
        self.client = redis_client
        self.window_seconds = window_seconds
        self.prefix = prefix

    def _key(self, second: int) -> str:
        return f"{self.prefix}{second}"

    def record(self, client_ip: str, status_code: int, bytes_in: int, duration_ms: float, simulated: bool, now_ts: float) -> None:
        second = int(now_ts)
        key = self._key(second)
        pipe = self.client.pipeline()
        pipe.hincrby(key, "requests", 1)
        pipe.hincrby(key, "errors", int(status_code >= 400))
        pipe.hincrby(key, "bytes_in", bytes_in)
        pipe.hincrby(key, "synthetic", int(simulated))
        pipe.hincrbyfloat(key, "latency_sum_ms", duration_ms)
        pipe.pfadd(f"{key}:ips", client_ip)
        pipe.expire(key, self.window_seconds * 3)
        pipe.expire(f"{key}:ips", self.window_seconds * 3)
        pipe.execute()

    def snapshot(self, now_ts: float) -> dict:
        now_sec = int(now_ts)
        start_sec = now_sec - self.window_seconds + 1
        keys = [self._key(sec) for sec in range(start_sec, now_sec + 1)]
        pipe = self.client.pipeline()
        for key in keys:
            pipe.hgetall(key)
            pipe.pfcount(f"{key}:ips")
        rows = pipe.execute()
        buckets = [rows[index * 2] for index in range(self.window_seconds)]
        series = []
        for index, row in enumerate(buckets):
            count = int(row.get("requests", 0))
            series.append(
                {
                    "requests": count,
                    "errors": int(row.get("errors", 0)),
                    "unique_ips": int(rows[index * 2 + 1]),
                    "bytes_in": int(row.get("bytes_in", 0)),
                    "avg_latency_ms": round(float(row.get("latency_sum_ms", 0.0)) / count, 2) if count else 0.0,
                }
            )
        ip_keys = [f"{key}:ips" for key in keys]
        unique_ips = int(self.client.pfcount(*ip_keys)) if ip_keys else 0
        return {
            "total_requests_window": sum(row["requests"] for row in series),
            "error_count": sum(row["errors"] for row in series),
            "bytes_in_total": sum(row["bytes_in"] for row in series),
            "synthetic_requests_window": sum(int(row.get("synthetic", 0)) for row in buckets),
            "unique_ips": unique_ips,
            "series": series,
        }

    def clear(self) -> None:
        keys = list(self.client.scan_iter(match=f"{self.prefix}*"))
        if keys:
            self.client.delete(*keys)


class ResilientTrafficCounters:
    def __init__(self, redis_client, window_seconds: int = 60):
        self.redis = RedisTrafficCounters(redis_client, window_seconds)
        self.fallback = InMemoryTrafficCounters(window_seconds)
        self._redis_available = True

    @property
    def backend_name(self) -> str:
        return "redis" if self._redis_available else "memory_fallback"

    def record(self, client_ip: str, status_code: int, bytes_in: int, duration_ms: float, simulated: bool, now_ts: float) -> None:
        if not self._redis_available:
            self.fallback.record(client_ip, status_code, bytes_in, duration_ms, simulated, now_ts)
            return
        try:
            self.redis.record(client_ip, status_code, bytes_in, duration_ms, simulated, now_ts)
        except Exception as error:
            logger.warning("Redis unavailable for traffic counters; using process-local fallback: %s", error)
            self._redis_available = False
            self.fallback.record(client_ip, status_code, bytes_in, duration_ms, simulated, now_ts)

    def snapshot(self, now_ts: float) -> dict:
        if not self._redis_available:
            return self.fallback.snapshot(now_ts)
        try:
            return self.redis.snapshot(now_ts)
        except Exception as error:
            logger.warning("Redis unavailable for traffic snapshot; using process-local fallback: %s", error)
            self._redis_available = False
            return self.fallback.snapshot(now_ts)

    def clear(self) -> None:
        self.fallback.clear()
        if self._redis_available:
            try:
                self.redis.clear()
            except Exception as error:
                logger.warning("Redis unavailable while clearing traffic counters: %s", error)
                self._redis_available = False


def build_stores(redis_url: str) -> tuple[RateLimiter, TokenRevocationStore]:
    if redis_url:
        import redis
        client = redis.Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=0.5, socket_timeout=0.5)
        return RedisRateLimiter(client), RedisTokenRevocationStore(client)
    return InMemoryRateLimiter(), InMemoryTokenRevocationStore()


rate_limiter, token_store = build_stores(settings.redis_url)


def build_traffic_counters(redis_url: str):
    if redis_url:
        import redis
        client = redis.Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=0.5, socket_timeout=0.5)
        return ResilientTrafficCounters(client)
    return InMemoryTrafficCounters()


traffic_counters = build_traffic_counters(settings.redis_url)
