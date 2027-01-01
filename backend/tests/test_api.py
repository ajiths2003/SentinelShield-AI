import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
import jwt
import pytest

_TMP_DB = Path(tempfile.mkdtemp(prefix="sentinelshield_test_")) / "test.db"
os.environ.setdefault("ADMIN_USERNAME", "admin")
os.environ.setdefault("ADMIN_PASSWORD", "test-password-123")
os.environ.setdefault("JWT_SECRET", "t" * 40)
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMP_DB.as_posix()}")
os.environ.setdefault("REDIS_URL", "")

from fastapi.testclient import TestClient
from app.core.config import settings
from app.core.security import clear_revoked_tokens, create_token
from app.main import app
from app.monitoring.collector import TrafficCollector, collector
from app.services.stores import InMemoryRateLimiter, rate_limiter


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def reset_state():
    rate_limiter.clear()
    clear_revoked_tokens()
    collector.clear()
    yield
    rate_limiter.clear()
    clear_revoked_tokens()
    collector.clear()


def login(client: TestClient, password: str, username: str = "admin", headers: dict | None = None):
    return client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers=headers,
    )


def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health_and_security_headers(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert res.headers["cache-control"] == "no-store"


def test_login_me_and_system_health_flow(client: TestClient):
    assert client.get("/api/system/health").status_code == 401
    res = login(client, "test-password-123")
    assert res.status_code == 200
    token = res.json()["access_token"]

    me = client.get("/api/auth/me", headers=auth_headers(token))
    assert me.status_code == 200
    assert me.json()["username"] == "admin"
    assert me.json()["role"] == "admin"

    health = client.get("/api/system/health", headers=auth_headers(token))
    assert health.status_code == 200
    body = health.json()
    assert isinstance(body["cpu_percent"], (int, float))
    assert isinstance(body["memory_percent"], (int, float))
    assert body["detection_status"] == "active"
    assert body["database_backend"] == "sqlite"
    assert body["rate_limit_backend"] == "memory"
    assert body["token_store_backend"] == "memory"
    assert isinstance(body["requests_per_sec"], (int, float))
    assert isinstance(body["error_rate"], (int, float))


def test_wrong_credentials_and_validation(client: TestClient):
    assert login(client, "bad", username="wrong-user").status_code == 401
    assert login(client, "test-password-123", username="wrong-user").status_code == 401
    assert client.post("/api/auth/login", json={"username": "", "password": "pw"}).status_code == 422


def test_logout_revokes_token(client: TestClient):
    token = login(client, "test-password-123").json()["access_token"]
    assert client.get("/api/system/health", headers=auth_headers(token)).status_code == 200
    assert client.post("/api/auth/logout", headers=auth_headers(token)).status_code == 204
    assert client.get("/api/system/health", headers=auth_headers(token)).status_code == 401


def test_invalid_expired_and_wrong_subject_tokens(client: TestClient):
    assert client.get("/api/system/health", headers=auth_headers("not-a-jwt")).status_code == 401

    now = datetime.now(timezone.utc)
    expired = jwt.encode(
        {
            "sub": settings.admin_username,
            "iat": int((now - timedelta(minutes=10)).timestamp()),
            "exp": int((now - timedelta(minutes=1)).timestamp()),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "jti": "expired-jti",
        },
        settings.jwt_secret,
        algorithm="HS256",
    )
    assert client.get("/api/system/health", headers=auth_headers(expired)).status_code == 401

    wrong_sub = create_token("other-user")
    assert client.get("/api/system/health", headers=auth_headers(wrong_sub)).status_code == 403


def test_blocked_ip_crud_and_audit_logs(client: TestClient):
    token = login(client, "test-password-123").json()["access_token"]
    headers = auth_headers(token)

    bad = client.post("/api/mitigation/blocked-ips", json={"ip_address": "not-an-ip", "reason": "bad"}, headers=headers)
    assert bad.status_code == 422

    created = client.post(
        "/api/mitigation/blocked-ips",
        json={"ip_address": "203.0.113.42", "reason": "SYN flood test"},
        headers=headers,
    )
    assert created.status_code == 201
    block_id = created.json()["id"]

    dup = client.post(
        "/api/mitigation/blocked-ips",
        json={"ip_address": "203.0.113.42", "reason": "duplicate"},
        headers=headers,
    )
    assert dup.status_code == 409

    listed = client.get("/api/mitigation/blocked-ips", headers=headers)
    assert listed.status_code == 200
    assert any(item["ip_address"] == "203.0.113.42" for item in listed.json())

    cidr = client.post(
        "/api/mitigation/blocked-ips",
        json={"ip_address": "198.51.100.0/24", "reason": "Botnet subnet"},
        headers=headers,
    )
    assert cidr.status_code == 201
    assert client.delete(f"/api/mitigation/blocked-ips/{cidr.json()['id']}", headers=headers).status_code == 204

    assert client.delete(f"/api/mitigation/blocked-ips/{block_id}", headers=headers).status_code == 204
    assert client.delete(f"/api/mitigation/blocked-ips/{block_id}", headers=headers).status_code == 404

    logs = client.get("/api/audit-logs", headers=headers)
    assert logs.status_code == 200
    actions = {entry["action"] for entry in logs.json()}
    assert "mitigation.ip_blocked" in actions
    assert "mitigation.ip_unblocked" in actions

    assert client.get("/api/alerts", headers=headers).status_code == 200
    assert client.get("/api/incidents", headers=headers).status_code == 200

    expired = client.post(
        "/api/mitigation/blocked-ips",
        json={"ip_address": "203.0.113.43", "reason": "past expiry", "expires_at": "2000-01-01T00:00:00Z"},
        headers=headers,
    )
    assert expired.status_code == 422


def test_gateway_check_enforces_cidr_and_requires_internal_secret(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "gateway_enforcement_enabled", True)
    monkeypatch.setattr(settings, "gateway_shared_secret", "g" * 48)
    token = login(client, "test-password-123").json()["access_token"]
    created = client.post(
        "/api/mitigation/blocked-ips",
        json={"ip_address": "203.0.113.0/24", "reason": "gateway test"},
        headers=auth_headers(token),
    )
    assert created.status_code == 201
    assert created.json()["gateway_enforced"] is True

    blocked = client.get(
        "/api/gateway/check",
        headers={"X-Gateway-Secret": "g" * 48, "X-Gateway-Client-IP": "203.0.113.19"},
    )
    allowed = client.get(
        "/api/gateway/check",
        headers={"X-Gateway-Secret": "g" * 48, "X-Gateway-Client-IP": "198.51.100.19"},
    )
    invalid_secret = client.get(
        "/api/gateway/check",
        headers={"X-Gateway-Secret": "wrong", "X-Gateway-Client-IP": "203.0.113.19"},
    )
    assert blocked.status_code == 403
    assert allowed.status_code == 204
    assert invalid_secret.status_code == 404
    assert client.get("/api/mitigation/blocked-ips").status_code == 401
    assert client.post(
        "/api/mitigation/blocked-ips",
        json={"ip_address": "198.51.100.23", "reason": "unauthorized"},
    ).status_code == 401
    assert client.delete(f"/api/mitigation/blocked-ips/{created.json()['id']}", headers=auth_headers(token)).status_code == 204
    assert client.get(
        "/api/gateway/check",
        headers={"X-Gateway-Secret": "g" * 48, "X-Gateway-Client-IP": "203.0.113.19"},
    ).status_code == 204

def test_ml_prediction_is_distinct_and_creates_an_ml_alert(client: TestClient, monkeypatch):
    from app.detection import engine

    class PredictingModel:
        def predict(self, _features):
            return [-1]

        def decision_function(self, _features):
            return [-0.125]

    monkeypatch.setattr(engine, "load_model", lambda: PredictingModel())
    token = login(client, "test-password-123").json()["access_token"]
    headers = auth_headers(token)
    collector.record(
        client_ip="198.51.100.88",
        method="GET",
        path="/measured",
        status_code=200,
        duration_ms=25,
    )

    status = client.get("/api/detection/status", headers=headers)
    assert status.status_code == 200
    assert status.json()["ml_model_status"] == "ready"
    assert status.json()["ml_prediction"] == {"is_anomaly": True, "anomaly_score": 0.125}
    assert status.json()["statistical_score"] == status.json()["overall_score"]

    run = client.post("/api/detection/run", headers=headers)
    assert run.status_code == 200
    assert any(alert["alert_type"] == "ml_anomaly" for alert in client.get("/api/alerts", headers=headers).json())


def test_synthetic_dos_finding_never_creates_a_gateway_block(client: TestClient, monkeypatch):
    from app.detection import engine

    monkeypatch.setattr(settings, "gateway_enforcement_enabled", True)
    monkeypatch.setattr(settings, "gateway_shared_secret", "g" * 48)
    monkeypatch.setattr(
        engine,
        "evaluate_traffic",
        lambda _db: {
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
            "detection_enabled": True,
            "auto_mitigate": True,
            "baseline_source": "test_fixture",
            "overall_score": 0.0,
            "statistical_score": 0.0,
            "ml_model_status": "unavailable",
            "ml_prediction": None,
            "threat_level": "normal",
            "dos_findings": [{
                "source_ip": "192.0.2.88",
                "requests": 100,
                "error_rate": 0.0,
                "severity": "high",
                "reason": "synthetic fixture",
                "simulated": True,
            }],
            "ddos_findings": [],
            "feature_breakdown": [],
            "thresholds": {
                "dos_single_ip_threshold": 20,
                "ddos_rps_threshold": 10.0,
                "ddos_min_unique_ips": 15,
                "error_rate_threshold": 0.3,
                "anomaly_score_threshold": 0.65,
            },
            "window_metrics": {
                "requests_per_sec": 1.0,
                "unique_ips": 1,
                "error_rate": 0.0,
                "avg_latency_ms": 10.0,
                "path_entropy": 1.0,
                "total_requests_window": 100,
            },
        },
    )
    token = login(client, "test-password-123").json()["access_token"]
    run = client.post("/api/detection/run", headers=auth_headers(token))
    assert run.status_code == 200
    assert run.json()["auto_blocked"] == []
    assert run.json()["mitigation_pending"] == []
    blocks = client.get("/api/mitigation/blocked-ips", headers=auth_headers(token)).json()
    assert all(block["ip_address"] != "192.0.2.88" for block in blocks)


def test_token_revocation_store_outage_fails_closed(client: TestClient, monkeypatch):
    from app.core import security
    from app.services.stores import TokenStoreUnavailable

    token = create_token("admin")

    def unavailable(_jti):
        raise TokenStoreUnavailable("Redis unavailable")

    monkeypatch.setattr(security, "is_revoked", unavailable)
    response = client.get("/api/system/health", headers=auth_headers(token))
    assert response.status_code == 503


def test_rate_limit_and_reset_on_success(client: TestClient):
    assert [login(client, "bad").status_code for _ in range(4)] == [401] * 4
    assert login(client, "test-password-123").status_code == 200
    assert [login(client, "bad").status_code for _ in range(6)] == [401] * 5 + [429]


def test_rate_limiter_prunes_and_caps_keys():
    limiter = InMemoryRateLimiter(max_failures=2, window_seconds=10, max_keys=3)
    limiter.record_failure("1.1.1.1", now=0.0)
    limiter.record_failure("1.1.1.1", now=1.0)
    assert limiter.is_limited("1.1.1.1", now=2.0) is True
    assert limiter.is_limited("1.1.1.1", now=12.0) is False
    assert limiter.tracked_count() == 0

    for idx in range(5):
        limiter.record_failure(f"10.0.0.{idx}", now=20.0)
    assert limiter.tracked_count() == 3


def test_trusted_proxy_forwarded_header(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", "testclient")
    for _ in range(5):
        assert login(client, "bad", headers={"X-Forwarded-For": "203.0.113.10"}).status_code == 401
    assert login(client, "bad", headers={"X-Forwarded-For": "203.0.113.10"}).status_code == 429
    assert login(client, "test-password-123", headers={"X-Forwarded-For": "203.0.113.11"}).status_code == 200


def test_trusted_proxy_cidr_matching(monkeypatch):
    from app.api.routes import _is_trusted_proxy

    monkeypatch.setattr(settings, "trusted_proxies", "172.16.0.0/12")
    assert _is_trusted_proxy("172.18.0.5") is True
    assert _is_trusted_proxy("203.0.113.9") is False
    assert _is_trusted_proxy("unknown") is False


def test_traffic_collector_metrics_and_bounds():
    tc = TrafficCollector(window_seconds=10, retention_seconds=20)
    assert tc.should_track("/api/health") is True
    assert tc.should_track("/api/traffic/live") is False
    assert tc.should_track("/api/system/health") is False

    tc.record(client_ip="1.1.1.1", method="GET", path="/a", status_code=200, duration_ms=10, bytes_in=100, now_ts=100.0)
    tc.record(client_ip="2.2.2.2", method="GET", path="/b", status_code=429, duration_ms=30, bytes_in=300, now_ts=105.0)
    snap = tc.snapshot(now_ts=106.0)
    assert snap["total_requests_window"] == 2
    assert snap["unique_ips"] == 2
    assert snap["requests_per_sec"] == 0.2
    assert snap["error_rate"] == 0.5
    assert snap["avg_latency_ms"] == 20.0
    assert snap["path_entropy"] == 1.0
    assert len(snap["series"]) == 10

    aged = tc.snapshot(now_ts=120.0)
    assert aged["total_requests_window"] == 0


def test_live_traffic_simulate_and_snapshots(client: TestClient):
    assert client.get("/api/traffic/live").status_code == 401
    token = login(client, "test-password-123").json()["access_token"]
    headers = auth_headers(token)

    assert client.post("/api/traffic/simulate", json={"pattern": "invalid", "count": 5}, headers=headers).status_code == 422
    assert client.post("/api/traffic/simulate", json={"pattern": "burst", "count": 500}, headers=headers).status_code == 422

    sim = client.post("/api/traffic/simulate", json={"pattern": "flood", "count": 40}, headers=headers)
    assert sim.status_code == 200
    assert sim.json() == {"pattern": "flood", "injected": 40}

    live = client.get("/api/traffic/live", headers=headers)
    assert live.status_code == 200
    body = live.json()
    assert body["total_requests_window"] >= 40
    assert len(body["series"]) == 60
    assert len(body["top_ips"]) > 0
    assert any(ev["simulated"] is True for ev in body["recent"])

    saved = client.post("/api/traffic/snapshot", headers=headers)
    assert saved.status_code == 201
    snap_list = client.get("/api/traffic/snapshots?limit=5", headers=headers)
    assert snap_list.status_code == 200
    assert any(s["id"] == saved.json()["id"] for s in snap_list.json())

    logs = client.get("/api/audit-logs", headers=headers)
    assert any(entry["action"] == "traffic.simulated" for entry in logs.json())


def test_detection_alerts_incidents_and_settings(client: TestClient):
    assert client.get("/api/detection/status").status_code == 401
    token = login(client, "test-password-123").json()["access_token"]
    headers = auth_headers(token)

    cfg = client.get("/api/settings", headers=headers)
    assert cfg.status_code == 200
    assert cfg.json()["detection_enabled"] is True

    bad_cfg = {**cfg.json(), "anomaly_score_threshold": 5.0}
    assert client.put("/api/settings", json=bad_cfg, headers=headers).status_code == 422

    # Enable auto_mitigate and lower thresholds slightly for deterministic test
    new_cfg = {
        "detection_enabled": True,
        "auto_mitigate": True,
        "dos_single_ip_threshold": 10,
        "ddos_rps_threshold": 1.0,
        "ddos_min_unique_ips": 10,
        "error_rate_threshold": 0.25,
        "anomaly_score_threshold": 0.50,
    }
    updated = client.put("/api/settings", json=new_cfg, headers=headers)
    assert updated.status_code == 200
    assert updated.json()["auto_mitigate"] is True

    # Inject single-IP DoS from both a non-loopback IP and loopback 127.0.0.1
    for _ in range(12):
        collector.record(client_ip="203.0.113.77", method="GET", path="/login", status_code=401, duration_ms=40)
        collector.record(client_ip="127.0.0.1", method="GET", path="/login", status_code=401, duration_ms=10)
    # Inject distributed flood traffic
    client.post("/api/traffic/simulate", json={"pattern": "flood", "count": 90}, headers=headers)

    first_run = client.post("/api/detection/run", headers=headers)
    assert first_run.status_code == 200
    data = first_run.json()
    assert len(data["evaluation"]["dos_findings"]) >= 1
    assert len(data["evaluation"]["ddos_findings"]) >= 1
    assert len(data["evaluation"]["feature_breakdown"]) == 5
    assert data["alerts_created"] >= 2
    assert "203.0.113.77" in data["mitigation_pending"]
    assert "203.0.113.77" not in data["auto_blocked"]
    assert "127.0.0.1" not in data["auto_blocked"]

    # Second run immediately should deduplicate open alerts
    second_run = client.post("/api/detection/run", headers=headers)
    assert second_run.status_code == 200
    assert second_run.json()["alerts_created"] == 0

    # Acknowledge & resolve first alert
    alerts = client.get("/api/alerts?status=open", headers=headers).json()
    assert len(alerts) >= 2
    aid = alerts[0]["id"]
    assert client.patch(f"/api/alerts/{aid}", json={"status": "acknowledged"}, headers=headers).json()["status"] == "acknowledged"
    assert client.patch(f"/api/alerts/{aid}", json={"status": "resolved"}, headers=headers).json()["status"] == "resolved"
    assert client.patch("/api/alerts/999999", json={"status": "resolved"}, headers=headers).status_code == 404

    # Create, mitigate, close, and reopen an incident
    inc = client.post(
        "/api/incidents",
        json={"title": "Test incident", "severity": "high", "summary": "Manual test"},
        headers=headers,
    )
    assert inc.status_code == 201
    iid = inc.json()["id"]
    closed = client.patch(f"/api/incidents/{iid}", json={"status": "closed"}, headers=headers)
    assert closed.status_code == 200
    assert closed.json()["resolved_at"] is not None
    reopened = client.patch(f"/api/incidents/{iid}", json={"status": "open"}, headers=headers)
    assert reopened.status_code == 200
    assert reopened.json()["resolved_at"] is None
