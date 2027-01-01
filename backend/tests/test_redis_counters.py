from collections import defaultdict

import pytest

from app.services.stores import (
    RedisRateLimiter,
    RedisTokenRevocationStore,
    RedisTrafficCounters,
    ResilientTrafficCounters,
    TokenStoreUnavailable,
)


class FakePipeline:
    def __init__(self, client):
        self.client = client
        self.operations = []

    def __getattr__(self, name):
        def queue(*args):
            self.operations.append((name, args))
            return self
        return queue

    def execute(self):
        return [getattr(self.client, name)(*args) for name, args in self.operations]


class FakeRedis:
    def __init__(self):
        self.hashes = defaultdict(dict)
        self.cardinality = defaultdict(set)
        self.sorted_sets = defaultdict(dict)

    def pipeline(self):
        return FakePipeline(self)

    def hincrby(self, key, field, amount):
        self.hashes[key][field] = int(self.hashes[key].get(field, 0)) + amount
        return self.hashes[key][field]

    def hincrbyfloat(self, key, field, amount):
        self.hashes[key][field] = float(self.hashes[key].get(field, 0)) + amount
        return self.hashes[key][field]

    def pfadd(self, key, value):
        previous = len(self.cardinality[key])
        self.cardinality[key].add(value)
        return int(len(self.cardinality[key]) != previous)

    def pfcount(self, *keys):
        return len(set().union(*(self.cardinality[key] for key in keys)))

    def hgetall(self, key):
        return dict(self.hashes[key])

    def expire(self, *_args):
        return True

    def zremrangebyscore(self, key, _minimum, maximum):
        expired = [member for member, score in self.sorted_sets[key].items() if score <= float(maximum)]
        for member in expired:
            del self.sorted_sets[key][member]
        return len(expired)

    def zcard(self, key):
        return len(self.sorted_sets[key])

    def zadd(self, key, values):
        self.sorted_sets[key].update(values)
        return len(values)


class BrokenRedis:
    def pipeline(self):
        raise ConnectionError("redis unavailable")


def test_redis_traffic_counters_roll_across_seconds_and_mark_synthetic():
    counters = RedisTrafficCounters(FakeRedis(), window_seconds=3)
    counters.record("203.0.113.1", 200, 100, 10.0, False, 101.2)
    counters.record("203.0.113.1", 500, 200, 30.0, True, 102.2)
    counters.record("198.51.100.2", 200, 300, 20.0, False, 102.4)

    snapshot = counters.snapshot(103.0)
    assert snapshot["total_requests_window"] == 3
    assert snapshot["error_count"] == 1
    assert snapshot["bytes_in_total"] == 600
    assert snapshot["synthetic_requests_window"] == 1
    assert snapshot["unique_ips"] == 2
    assert snapshot["series"][-2]["requests"] == 2
    assert counters.snapshot(200.0)["total_requests_window"] == 0


def test_redis_login_limiter_keeps_limiting_during_normal_operation(monkeypatch):
    monkeypatch.setattr("app.services.stores.time.time", lambda: 1_000.0)
    limiter = RedisRateLimiter(FakeRedis(), max_failures=2, window_seconds=60)
    limiter.record_failure("client")
    assert limiter.is_limited("client") is False
    limiter.record_failure("client")
    assert limiter.is_limited("client") is True
    limiter.reset("client")
    assert limiter.is_limited("client") is False


def test_redis_traffic_counters_fall_back_and_report_degraded_backend():
    counters = ResilientTrafficCounters(BrokenRedis(), window_seconds=2)
    counters.record("192.0.2.1", 200, 50, 5.0, False, 10.5)
    assert counters.backend_name == "memory_fallback"
    assert counters.snapshot(10.5)["total_requests_window"] == 1


def test_redis_login_limiter_falls_back_on_connection_failure():
    limiter = RedisRateLimiter(BrokenRedis(), max_failures=2)
    limiter.record_failure("client")
    limiter.record_failure("client")
    assert limiter.backend_name == "memory_fallback"
    assert limiter.is_limited("client") is True


def test_redis_jwt_revocation_fails_closed_on_connection_failure():
    store = RedisTokenRevocationStore(BrokenRedis())
    with pytest.raises(TokenStoreUnavailable):
        store.is_revoked("token-id")
    assert store.backend_name == "memory_fallback"