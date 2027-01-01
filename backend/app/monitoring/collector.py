from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import math
import random
import threading
import time
from app.services.stores import InMemoryTrafficCounters, traffic_counters

_MAX_BUCKET_IPS = 2_000
_MAX_RECENT_EVENTS = 100
_MAX_TRACKED_IPS_IN_WINDOW = 5_000
_IGNORED_PREFIXES = ("/api/traffic", "/api/system/health")


@dataclass
class _Bucket:
    second: int
    requests: int = 0
    errors_4xx: int = 0
    errors_5xx: int = 0
    bytes_in: int = 0
    latency_sum_ms: float = 0.0
    ips: set[str] | None = None

    def __post_init__(self) -> None:
        if self.ips is None:
            self.ips = set()


class TrafficCollector:
    """Thread-safe rolling HTTP traffic telemetry collector and feature extractor."""

    def __init__(self, window_seconds: int = 60, retention_seconds: int = 120, counters=None):
        self.window_seconds = window_seconds
        self.retention_seconds = max(retention_seconds, window_seconds)
        self._lock = threading.Lock()
        self._buckets: dict[int, _Bucket] = {}
        self._recent: deque[dict] = deque(maxlen=_MAX_RECENT_EVENTS)
        # Recent per-request tuples for accurate top-IP / path / entropy stats in the window
        self._window_events: deque[tuple[float, str, str, int, int, float, bool]] = deque()
        self.counters = counters if counters is not None else InMemoryTrafficCounters(window_seconds)

    @property
    def counter_backend_name(self) -> str:
        return self.counters.backend_name

    @staticmethod
    def should_track(path: str) -> bool:
        return not any(path.startswith(prefix) for prefix in _IGNORED_PREFIXES)

    def _prune(self, now_sec: int, now_ts: float) -> None:
        min_bucket = now_sec - self.retention_seconds + 1
        stale_buckets = [sec for sec in self._buckets if sec < min_bucket]
        for sec in stale_buckets:
            del self._buckets[sec]

        cutoff = now_ts - self.window_seconds
        while self._window_events and self._window_events[0][0] < cutoff:
            self._window_events.popleft()

    def record(
        self,
        *,
        client_ip: str,
        method: str,
        path: str,
        status_code: int,
        duration_ms: float,
        bytes_in: int = 0,
        simulated: bool = False,
        now_ts: float | None = None,
    ) -> None:
        ts = time.time() if now_ts is None else now_ts
        sec = int(ts)
        safe_path = path[:128]
        safe_ip = (client_ip or "unknown")[:64]
        safe_bytes = max(0, int(bytes_in))
        safe_latency = max(0.0, float(duration_ms))

        with self._lock:
            self._prune(sec, ts)
            bucket = self._buckets.get(sec)
            if bucket is None:
                bucket = _Bucket(second=sec)
                self._buckets[sec] = bucket
            bucket.requests += 1
            if 400 <= status_code < 500:
                bucket.errors_4xx += 1
            elif status_code >= 500:
                bucket.errors_5xx += 1
            bucket.bytes_in += safe_bytes
            bucket.latency_sum_ms += safe_latency
            if bucket.ips is not None and len(bucket.ips) < _MAX_BUCKET_IPS:
                bucket.ips.add(safe_ip)

            self._window_events.append((ts, safe_ip, safe_path, status_code, safe_bytes, safe_latency, simulated))
            if len(self._window_events) > 20_000:
                self._window_events.popleft()

            self._recent.appendleft(
                {
                    "timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
                    "client_ip": safe_ip,
                    "method": method[:12],
                    "path": safe_path,
                    "status_code": status_code,
                    "duration_ms": round(safe_latency, 2),
                    "bytes_in": safe_bytes,
                    "simulated": simulated,
                }
            )
            self.counters.record(safe_ip, status_code, safe_bytes, safe_latency, simulated, ts)

    @staticmethod
    def _shannon_entropy(counts: Counter[str]) -> float:
        total = sum(counts.values())
        if total <= 1:
            return 0.0
        entropy = -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)
        return round(entropy, 3)

    def snapshot(self, *, now_ts: float | None = None, recent_limit: int = 25) -> dict:
        ts = time.time() if now_ts is None else now_ts
        now_sec = int(ts)
        with self._lock:
            self._prune(now_sec, ts)

            series = []
            start_sec = now_sec - self.window_seconds + 1
            for sec in range(start_sec, now_sec + 1):
                bucket = self._buckets.get(sec)
                if bucket is None:
                    series.append(
                        {
                            "timestamp": datetime.fromtimestamp(sec, tz=timezone.utc).isoformat(),
                            "requests": 0,
                            "errors": 0,
                            "unique_ips": 0,
                            "bytes_in": 0,
                            "avg_latency_ms": 0.0,
                        }
                    )
                else:
                    avg_lat = bucket.latency_sum_ms / bucket.requests if bucket.requests else 0.0
                    series.append(
                        {
                            "timestamp": datetime.fromtimestamp(sec, tz=timezone.utc).isoformat(),
                            "requests": bucket.requests,
                            "errors": bucket.errors_4xx + bucket.errors_5xx,
                            "unique_ips": len(bucket.ips) if bucket.ips else 0,
                            "bytes_in": bucket.bytes_in,
                            "avg_latency_ms": round(avg_lat, 2),
                        }
                    )

            total = len(self._window_events)
            ip_counts: Counter[str] = Counter()
            ip_errors: Counter[str] = Counter()
            ip_bytes: Counter[str] = Counter()
            ip_synthetic: Counter[str] = Counter()
            path_counts: Counter[str] = Counter()
            total_errors = 0
            total_bytes = 0
            total_latency = 0.0

            for _ev_ts, ip, path, status_code, b_in, lat, simulated in self._window_events:
                if len(ip_counts) < _MAX_TRACKED_IPS_IN_WINDOW or ip in ip_counts:
                    ip_counts[ip] += 1
                    ip_bytes[ip] += b_in
                    ip_synthetic[ip] += int(simulated)
                    if status_code >= 400:
                        ip_errors[ip] += 1
                path_counts[path] += 1
                if status_code >= 400:
                    total_errors += 1
                total_bytes += b_in
                total_latency += lat

            top_ips = [
                {
                    "ip_address": ip,
                    "requests": count,
                    "error_rate": round(ip_errors[ip] / count, 3) if count else 0.0,
                    "bytes_in": ip_bytes[ip],
                    "simulated": ip_synthetic[ip] == count,
                    "synthetic_requests": ip_synthetic[ip],
                }
                for ip, count in ip_counts.most_common(10)
            ]
            top_paths = [
                {"path": path, "requests": count}
                for path, count in path_counts.most_common(10)
            ]
            recent = list(self._recent)[:recent_limit]

        shared = self.counters.snapshot(ts)
        total = shared["total_requests_window"]
        total_errors = shared["error_count"]
        total_bytes = shared["bytes_in_total"]
        for point, shared_point in zip(series, shared["series"], strict=True):
            point.update(shared_point)
        rps = round(total / self.window_seconds, 2)
        error_rate = round(total_errors / total, 4) if total else 0.0
        avg_latency = round(sum(point["avg_latency_ms"] * point["requests"] for point in series) / total, 2) if total else 0.0
        bytes_per_sec = round(total_bytes / self.window_seconds, 1)

        return {
            "window_seconds": self.window_seconds,
            "window_start": datetime.fromtimestamp(start_sec, tz=timezone.utc),
            "requests_per_sec": rps,
            "total_requests_window": total,
            "unique_ips": shared["unique_ips"],
            "error_rate": error_rate,
            "avg_latency_ms": avg_latency,
            "bytes_in_total": total_bytes,
            "synthetic_requests_window": shared["synthetic_requests_window"],
            "traffic_counter_backend": self.counter_backend_name,
            "bytes_in_per_sec": bytes_per_sec,
            "path_entropy": self._shannon_entropy(path_counts),
            "series": series,
            "top_ips": top_ips,
            "top_paths": top_paths,
            "recent": recent,
        }

    def simulate_traffic(self, pattern: str, count: int) -> int:
        rng = random.Random()
        paths = ["/api/health", "/api/auth/login", "/products", "/search", "/checkout", "/assets/app.js"]
        now = time.time()
        max_offset = 4.0 if pattern == "flood" else 6.0 if pattern == "burst" else min(self.window_seconds - 1, 15.0)
        offsets = sorted((rng.uniform(0.0, max_offset) for _ in range(count)), reverse=True)

        for offset in offsets:
            if pattern == "flood":
                ip = f"198.51.100.{rng.randint(1, 120)}"
                path = rng.choice(["/api/auth/login", "/search", "/api/health"])
                method = "POST" if path == "/api/auth/login" else "GET"
                status = rng.choices([200, 429, 503, 401], weights=[15, 45, 25, 15])[0]
                duration = rng.uniform(80.0, 420.0)
                size = rng.randint(600, 3200)
            elif pattern == "burst":
                ip = rng.choice(["203.0.113.17", "203.0.113.42", "203.0.113.99"])
                path = rng.choice(["/api/auth/login", "/search", "/checkout"])
                method = "POST" if path == "/api/auth/login" else "GET"
                status = rng.choices([200, 401, 429, 404], weights=[40, 30, 20, 10])[0]
                duration = rng.uniform(25.0, 160.0)
                size = rng.randint(350, 1800)
            else:
                ip = f"192.0.2.{rng.randint(10, 60)}"
                path = rng.choice(paths)
                method = "GET"
                status = rng.choices([200, 204, 404], weights=[88, 8, 4])[0]
                duration = rng.uniform(4.0, 42.0)
                size = rng.randint(120, 950)

            self.record(
                client_ip=ip,
                method=method,
                path=path,
                status_code=status,
                duration_ms=duration,
                bytes_in=size,
                simulated=True,
                now_ts=now - offset,
            )
        return count

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._recent.clear()
            self._window_events.clear()
        self.counters.clear()


collector = TrafficCollector(counters=traffic_counters)
