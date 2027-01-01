from datetime import datetime, timezone
import ipaddress
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime


class SystemHealthResponse(BaseModel):
    cpu_percent: float
    memory_percent: float
    detection_status: str
    database_backend: str
    rate_limit_backend: str
    token_store_backend: str
    traffic_counter_backend: str
    gateway_enforcement_status: str
    active_ip_blocks: int
    open_alerts: int
    requests_per_sec: float
    error_rate: float


class BlockedIPCreate(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    reason: str = Field(min_length=1, max_length=255)
    expires_at: datetime | None = None

    @field_validator("ip_address")
    @classmethod
    def validate_ip_or_cidr(cls, value: str) -> str:
        cleaned = value.strip()
        if "/" in cleaned:
            ipaddress.ip_network(cleaned, strict=False)
        else:
            ipaddress.ip_address(cleaned)
        return cleaned

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        normalized = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
        if normalized <= datetime.now(timezone.utc):
            raise ValueError("expires_at must be in the future")
        return normalized


class BlockedIPResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip_address: str
    reason: str
    created_by_user_id: int | None
    expires_at: datetime | None
    created_at: datetime
    gateway_enforced: bool
    enforcement_status: Literal["enforced", "pending_gateway", "expired"]


class SecurityAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    severity: str
    alert_type: str
    source_ip: str | None
    message: str
    status: str
    created_at: datetime


class AlertUpdate(BaseModel):
    status: Literal["open", "acknowledged", "resolved"]


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    severity: str
    status: str
    summary: str
    started_at: datetime
    resolved_at: datetime | None


class IncidentCreate(BaseModel):
    title: str = Field(min_length=2, max_length=160)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    summary: str = Field(default="", max_length=2000)


class IncidentUpdate(BaseModel):
    status: Literal["open", "mitigated", "closed"]
    summary: str | None = Field(default=None, max_length=2000)


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    actor: str
    action: str
    target: str
    details: str
    created_at: datetime


class TrafficPoint(BaseModel):
    timestamp: str
    requests: int
    errors: int
    unique_ips: int
    bytes_in: int
    avg_latency_ms: float


class TopIP(BaseModel):
    ip_address: str
    requests: int
    error_rate: float
    bytes_in: int
    simulated: bool
    synthetic_requests: int


class TopPath(BaseModel):
    path: str
    requests: int


class RecentRequest(BaseModel):
    timestamp: str
    client_ip: str
    method: str
    path: str
    status_code: int
    duration_ms: float
    bytes_in: int
    simulated: bool


class LiveTrafficResponse(BaseModel):
    window_seconds: int
    requests_per_sec: float
    total_requests_window: int
    synthetic_requests_window: int
    traffic_counter_backend: str
    unique_ips: int
    error_rate: float
    avg_latency_ms: float
    bytes_in_per_sec: float
    path_entropy: float
    series: list[TrafficPoint]
    top_ips: list[TopIP]
    top_paths: list[TopPath]
    recent: list[RecentRequest]


class TrafficSnapshotResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    window_start: datetime
    requests_per_sec: float
    unique_ips: int
    error_rate: float
    bytes_in: int
    anomaly_score: float | None


class TrafficSimulateRequest(BaseModel):
    pattern: Literal["normal", "burst", "flood"] = "normal"
    count: int = Field(default=30, ge=1, le=200)


class TrafficSimulateResponse(BaseModel):
    pattern: str
    injected: int


class FeatureContribution(BaseModel):
    feature: str
    value: float
    baseline_mean: float
    z_score: float
    score: float
    weight: float
    contribution: float


class DosFinding(BaseModel):
    source_ip: str
    requests: int
    error_rate: float
    severity: str
    reason: str
    simulated: bool = False


class DdosFinding(BaseModel):
    rule: str
    severity: str
    requests_per_sec: float
    unique_ips: int
    error_rate: float
    reason: str


class DetectionThresholds(BaseModel):
    dos_single_ip_threshold: int
    ddos_rps_threshold: float
    ddos_min_unique_ips: int
    error_rate_threshold: float
    anomaly_score_threshold: float


class DetectionStatusResponse(BaseModel):
    evaluated_at: str
    detection_enabled: bool
    auto_mitigate: bool
    baseline_source: str
    overall_score: float
    statistical_score: float
    ml_model_status: Literal["ready", "unavailable"]
    ml_prediction: dict[str, float | bool] | None
    threat_level: str
    dos_findings: list[DosFinding]
    ddos_findings: list[DdosFinding]
    feature_breakdown: list[FeatureContribution]
    thresholds: DetectionThresholds
    window_metrics: dict[str, float | int]


class DetectionRunResponse(BaseModel):
    evaluation: DetectionStatusResponse
    alerts_created: int
    incidents_created: int
    auto_blocked: list[str]
    mitigation_pending: list[str]


class SettingsResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    detection_enabled: bool
    auto_mitigate: bool
    dos_single_ip_threshold: int
    ddos_rps_threshold: float
    ddos_min_unique_ips: int
    error_rate_threshold: float
    anomaly_score_threshold: float
    updated_at: datetime


class SettingsUpdate(BaseModel):
    detection_enabled: bool
    auto_mitigate: bool
    dos_single_ip_threshold: int = Field(ge=5, le=10000)
    ddos_rps_threshold: float = Field(ge=0.2, le=10000.0)
    ddos_min_unique_ips: int = Field(ge=2, le=10000)
    error_rate_threshold: float = Field(ge=0.05, le=1.0)
    anomaly_score_threshold: float = Field(ge=0.2, le=0.99)
