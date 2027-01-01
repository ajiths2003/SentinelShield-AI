from datetime import datetime, timezone
import hmac
import ipaddress
import threading
import time
import psutil
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.network import get_client_ip, is_trusted_proxy
from app.core.config import settings
from app.core.security import create_token, require_admin, require_admin_claims, revoke_token
from app.database.session import database_kind, get_db
from app.detection.engine import evaluate_traffic, get_or_create_settings, run_detection_cycle
from app.models.entities import AuditLog, BlockedIP, Incident, SecurityAlert, TrafficSnapshot, User
from app.mitigation.gateway import active_block_count, enforcement_status, is_client_blocked
from app.monitoring.collector import collector
from app.schemas.api import (
    AlertUpdate,
    AuditLogResponse,
    BlockedIPCreate,
    BlockedIPResponse,
    DetectionRunResponse,
    DetectionStatusResponse,
    IncidentCreate,
    IncidentResponse,
    IncidentUpdate,
    LiveTrafficResponse,
    LoginRequest,
    SecurityAlertResponse,
    SettingsResponse,
    SettingsUpdate,
    SystemHealthResponse,
    TokenResponse,
    TrafficSimulateRequest,
    TrafficSimulateResponse,
    TrafficSnapshotResponse,
    UserResponse,
)
from app.services.auth_service import authenticate_user, write_audit_log
from app.services.stores import rate_limiter, token_store

router = APIRouter(prefix="/api")

# Re-export for backwards compatibility with existing imports/tests
_is_trusted_proxy = is_trusted_proxy

# Prime psutil's non-blocking CPU delta baseline once on import
psutil.cpu_percent(interval=None)
_cpu_lock = threading.Lock()
_cpu_cache: tuple[float, float] = (0.0, 0.0)


def _get_cpu_percent() -> float:
    global _cpu_cache
    now = time.monotonic()
    with _cpu_lock:
        ts, value = _cpu_cache
        if ts == 0.0 or now - ts >= 1.0:
            value = psutil.cpu_percent(interval=None)
            _cpu_cache = (now, value)
        return value


def persist_traffic_snapshot(db: Session) -> TrafficSnapshot:
    snap = collector.snapshot(recent_limit=0)
    evaluation = evaluate_traffic(db, snap=snap)
    entry = TrafficSnapshot(
        window_start=snap["window_start"],
        requests_per_sec=snap["requests_per_sec"],
        unique_ips=snap["unique_ips"],
        error_rate=snap["error_rate"],
        bytes_in=snap["bytes_in_total"],
        anomaly_score=evaluation["overall_score"],
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


@router.get("/health")
def health():
    return {"status": "ok"}


@router.post("/auth/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = get_client_ip(request)
    if rate_limiter.is_limited(client_ip):
        raise HTTPException(
            429,
            "Too many attempts. Wait one minute.",
            {"Retry-After": str(rate_limiter.window_seconds)},
        )
    user = authenticate_user(db, body.username, body.password)
    if user is None:
        rate_limiter.record_failure(client_ip)
        write_audit_log(db, body.username, "auth.login_failed", client_ip)
        db.commit()
        raise HTTPException(401, "Wrong username or password")
    rate_limiter.reset(client_ip)
    write_audit_log(db, user.username, "auth.login_succeeded", client_ip)
    db.commit()
    return TokenResponse(access_token=create_token(user.username, role=user.role))


@router.post("/auth/logout", status_code=204)
def logout(claims: dict = Depends(require_admin_claims), db: Session = Depends(get_db)):
    revoke_token(claims["jti"], claims["exp"])
    write_audit_log(db, claims["sub"], "auth.logout", claims["jti"][:8])
    db.commit()


@router.get("/auth/me", response_model=UserResponse)
def me(username: str = Depends(require_admin), db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        raise HTTPException(404, "User not found")
    return user


@router.get("/system/health", response_model=SystemHealthResponse, dependencies=[Depends(require_admin)])
def system_health(db: Session = Depends(get_db)):
    cfg = get_or_create_settings(db)
    active_blocks = active_block_count(db)
    open_alerts = db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.status == "open")) or 0
    snap = collector.snapshot(recent_limit=0)
    return SystemHealthResponse(
        cpu_percent=_get_cpu_percent(),
        memory_percent=psutil.virtual_memory().percent,
        detection_status="active" if cfg.detection_enabled else "paused",
        database_backend=database_kind(),
        rate_limit_backend=rate_limiter.backend_name,
        token_store_backend=token_store.backend_name,
        traffic_counter_backend=collector.counter_backend_name,
        gateway_enforcement_status="active" if settings.gateway_is_enforcing else "unavailable",
        active_ip_blocks=active_blocks,
        open_alerts=open_alerts,
        requests_per_sec=snap["requests_per_sec"],
        error_rate=snap["error_rate"],
    )


@router.get("/traffic/live", response_model=LiveTrafficResponse, dependencies=[Depends(require_admin)])
def live_traffic():
    snap = collector.snapshot(recent_limit=25)
    return LiveTrafficResponse(
        window_seconds=snap["window_seconds"],
        requests_per_sec=snap["requests_per_sec"],
        total_requests_window=snap["total_requests_window"],
        synthetic_requests_window=snap["synthetic_requests_window"],
        traffic_counter_backend=snap["traffic_counter_backend"],
        unique_ips=snap["unique_ips"],
        error_rate=snap["error_rate"],
        avg_latency_ms=snap["avg_latency_ms"],
        bytes_in_per_sec=snap["bytes_in_per_sec"],
        path_entropy=snap["path_entropy"],
        series=snap["series"],
        top_ips=snap["top_ips"],
        top_paths=snap["top_paths"],
        recent=snap["recent"],
    )


@router.get("/gateway/check", status_code=204, include_in_schema=False)
def gateway_check(request: Request, db: Session = Depends(get_db)):
    if not settings.gateway_is_enforcing:
        raise HTTPException(503, "Gateway enforcement is not configured")
    supplied_secret = request.headers.get("x-gateway-secret", "")
    if not hmac.compare_digest(supplied_secret, settings.gateway_shared_secret):
        raise HTTPException(404, "Not found")
    client_ip = request.headers.get("x-gateway-client-ip", "")
    if not client_ip:
        raise HTTPException(400, "Gateway client IP is required")
    try:
        ipaddress.ip_address(client_ip)
    except ValueError:
        raise HTTPException(400, "Gateway client IP is invalid") from None
    if is_client_blocked(db, client_ip):
        raise HTTPException(403, "Client IP is blocked")
    return None


@router.get("/traffic/snapshots", response_model=list[TrafficSnapshotResponse], dependencies=[Depends(require_admin)])
def list_traffic_snapshots(limit: int = Query(default=30, ge=1, le=200), db: Session = Depends(get_db)):
    return list(db.scalars(select(TrafficSnapshot).order_by(TrafficSnapshot.window_start.desc()).limit(limit)))


@router.post("/traffic/snapshot", response_model=TrafficSnapshotResponse, status_code=201, dependencies=[Depends(require_admin)])
def create_traffic_snapshot(db: Session = Depends(get_db)):
    return persist_traffic_snapshot(db)


@router.post("/traffic/simulate", response_model=TrafficSimulateResponse)
def simulate_traffic(
    body: TrafficSimulateRequest,
    username: str = Depends(require_admin),
    db: Session = Depends(get_db),
):
    injected = collector.simulate_traffic(body.pattern, body.count)
    write_audit_log(db, username, "traffic.simulated", body.pattern, f"{injected} synthetic events")
    db.commit()
    return TrafficSimulateResponse(pattern=body.pattern, injected=injected)


@router.get("/detection/status", response_model=DetectionStatusResponse, dependencies=[Depends(require_admin)])
def detection_status(db: Session = Depends(get_db)):
    return evaluate_traffic(db)


@router.post("/detection/run", response_model=DetectionRunResponse)
def trigger_detection(username: str = Depends(require_admin), db: Session = Depends(get_db)):
    return run_detection_cycle(db, actor=username)


@router.get("/alerts", response_model=list[SecurityAlertResponse], dependencies=[Depends(require_admin)])
def list_alerts(
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = select(SecurityAlert).order_by(SecurityAlert.created_at.desc())
    if status in ("open", "acknowledged", "resolved"):
        query = query.where(SecurityAlert.status == status)
    return list(db.scalars(query.limit(limit)))


@router.patch("/alerts/{alert_id}", response_model=SecurityAlertResponse)
def update_alert(alert_id: int, body: AlertUpdate, username: str = Depends(require_admin), db: Session = Depends(get_db)):
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    alert.status = body.status
    write_audit_log(db, username, "alert.status_updated", f"alert:{alert_id}", body.status)
    db.commit()
    db.refresh(alert)
    return alert


@router.get("/incidents", response_model=list[IncidentResponse], dependencies=[Depends(require_admin)])
def list_incidents(
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = select(Incident).order_by(Incident.started_at.desc())
    if status in ("open", "mitigated", "closed"):
        query = query.where(Incident.status == status)
    return list(db.scalars(query.limit(limit)))


@router.post("/incidents", response_model=IncidentResponse, status_code=201)
def create_incident(body: IncidentCreate, username: str = Depends(require_admin), db: Session = Depends(get_db)):
    entry = Incident(title=body.title, severity=body.severity, summary=body.summary, status="open")
    db.add(entry)
    write_audit_log(db, username, "incident.created", body.title, body.severity)
    db.commit()
    db.refresh(entry)
    return entry


@router.patch("/incidents/{incident_id}", response_model=IncidentResponse)
def update_incident(
    incident_id: int,
    body: IncidentUpdate,
    username: str = Depends(require_admin),
    db: Session = Depends(get_db),
):
    entry = db.get(Incident, incident_id)
    if entry is None:
        raise HTTPException(404, "Incident not found")
    entry.status = body.status
    if body.summary is not None:
        entry.summary = body.summary
    if body.status in ("mitigated", "closed"):
        entry.resolved_at = entry.resolved_at or datetime.now(timezone.utc)
    else:
        entry.resolved_at = None
    write_audit_log(db, username, "incident.status_updated", f"incident:{incident_id}", body.status)
    db.commit()
    db.refresh(entry)
    return entry


@router.get("/mitigation/blocked-ips", response_model=list[BlockedIPResponse], dependencies=[Depends(require_admin)])
def list_blocked_ips(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    entries = list(db.scalars(select(BlockedIP).order_by(BlockedIP.created_at.desc()).limit(limit)))
    return [
        {
            "id": entry.id,
            "ip_address": entry.ip_address,
            "reason": entry.reason,
            "created_by_user_id": entry.created_by_user_id,
            "expires_at": entry.expires_at,
            "created_at": entry.created_at,
            "gateway_enforced": enforcement_status(entry) == "enforced",
            "enforcement_status": enforcement_status(entry),
        }
        for entry in entries
    ]


@router.post("/mitigation/blocked-ips", response_model=BlockedIPResponse, status_code=201)
def block_ip(body: BlockedIPCreate, username: str = Depends(require_admin), db: Session = Depends(get_db)):
    actor = db.scalar(select(User).where(User.username == username))
    entry = BlockedIP(
        ip_address=body.ip_address,
        reason=body.reason,
        expires_at=body.expires_at,
        created_by_user_id=actor.id if actor else None,
    )
    db.add(entry)
    write_audit_log(db, username, "mitigation.ip_blocked", body.ip_address, body.reason)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "IP address is already blocked")
    db.refresh(entry)
    status = enforcement_status(entry)
    return {
        "id": entry.id,
        "ip_address": entry.ip_address,
        "reason": entry.reason,
        "created_by_user_id": entry.created_by_user_id,
        "expires_at": entry.expires_at,
        "created_at": entry.created_at,
        "gateway_enforced": status == "enforced",
        "enforcement_status": status,
    }


@router.delete("/mitigation/blocked-ips/{block_id}", status_code=204)
def unblock_ip(block_id: int, username: str = Depends(require_admin), db: Session = Depends(get_db)):
    entry = db.get(BlockedIP, block_id)
    if entry is None:
        raise HTTPException(404, "Blocked IP not found")
    ip_address = entry.ip_address
    db.delete(entry)
    write_audit_log(db, username, "mitigation.ip_unblocked", ip_address)
    db.commit()


@router.get("/settings", response_model=SettingsResponse, dependencies=[Depends(require_admin)])
def get_settings(db: Session = Depends(get_db)):
    return get_or_create_settings(db)


@router.put("/settings", response_model=SettingsResponse)
def update_settings(body: SettingsUpdate, username: str = Depends(require_admin), db: Session = Depends(get_db)):
    cfg = get_or_create_settings(db)
    cfg.detection_enabled = body.detection_enabled
    cfg.auto_mitigate = body.auto_mitigate
    cfg.dos_single_ip_threshold = body.dos_single_ip_threshold
    cfg.ddos_rps_threshold = body.ddos_rps_threshold
    cfg.ddos_min_unique_ips = body.ddos_min_unique_ips
    cfg.error_rate_threshold = body.error_rate_threshold
    cfg.anomaly_score_threshold = body.anomaly_score_threshold
    write_audit_log(
        db,
        username,
        "settings.updated",
        "detection_settings",
        f"enabled={cfg.detection_enabled}, auto_mitigate={cfg.auto_mitigate}",
    )
    db.commit()
    db.refresh(cfg)
    return cfg


@router.get("/audit-logs", response_model=list[AuditLogResponse], dependencies=[Depends(require_admin)])
def list_audit_logs(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)):
    return list(db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)))
