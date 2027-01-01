from datetime import datetime, timedelta, timezone
import ipaddress
import json
import math
from pathlib import Path
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.models.entities import BlockedIP, DetectionSettings, Incident, SecurityAlert, TrafficSnapshot
from app.monitoring.collector import collector
from app.services.auth_service import write_audit_log
from app.detection.ml import load_model, predict_rows
from app.mitigation.gateway import enforcement_status

_BASELINE_MODEL_PATH = Path(__file__).parents[3] / "ml-engine" / "saved_models" / "baseline_stats.json"

_DEFAULT_BASELINE = {
    "requests_per_sec": {"mean": 0.3, "std": 0.45},
    "unique_ips": {"mean": 3.0, "std": 4.0},
    "error_rate": {"mean": 0.05, "std": 0.10},
    "avg_latency_ms": {"mean": 25.0, "std": 35.0},
    "path_entropy": {"mean": 1.6, "std": 0.65},
}

_FEATURE_WEIGHTS = {
    "requests_per_sec": 0.30,
    "unique_ips": 0.22,
    "error_rate": 0.22,
    "avg_latency_ms": 0.16,
    "path_entropy": 0.10,
}


def get_or_create_settings(db: Session) -> DetectionSettings:
    cfg = db.get(DetectionSettings, 1)
    if cfg is None:
        cfg = DetectionSettings(id=1)
        db.add(cfg)
        db.commit()
        db.refresh(cfg)
    return cfg


def _load_baseline(db: Session) -> tuple[dict[str, dict[str, float]], str]:
    # Prefer saved baseline artifact produced by ml-engine/training/baseline_model.py
    if _BASELINE_MODEL_PATH.is_file():
        try:
            payload = json.loads(_BASELINE_MODEL_PATH.read_text(encoding="utf-8"))
            stats = payload.get("features")
            if isinstance(stats, dict) and all(k in stats for k in _FEATURE_WEIGHTS):
                return stats, "statistical_artifact"
        except (OSError, ValueError, TypeError):
            pass

    # Fall back to rolling historical TrafficSnapshot statistics when enough history exists
    rows = list(db.scalars(select(TrafficSnapshot).order_by(TrafficSnapshot.window_start.desc()).limit(60)))
    if len(rows) >= 12:
        def _mean_std(values: list[float], min_std: float) -> dict[str, float]:
            mean = sum(values) / len(values)
            var = sum((v - mean) ** 2 for v in values) / len(values)
            return {"mean": mean, "std": max(math.sqrt(var), min_std)}

        return {
            "requests_per_sec": _mean_std([r.requests_per_sec for r in rows], 0.35),
            "unique_ips": _mean_std([float(r.unique_ips) for r in rows], 3.0),
            "error_rate": _mean_std([r.error_rate for r in rows], 0.08),
            "avg_latency_ms": _DEFAULT_BASELINE["avg_latency_ms"],
            "path_entropy": _DEFAULT_BASELINE["path_entropy"],
        }, "db_history"

    return _DEFAULT_BASELINE, "cold_start_default"


def _is_non_routable_safe_ip(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
        return addr.is_loopback or addr.is_unspecified
    except ValueError:
        return True


def _sigmoid_score(z: float) -> float:
    # Maps positive deviation z-score cleanly onto 0..1 (z=0 -> ~0.12, z=2.5 -> ~0.5, z=5 -> ~0.88)
    clamped = max(-6.0, min(10.0, z))
    return 1.0 / (1.0 + math.exp(-0.85 * (clamped - 2.4)))


def evaluate_traffic(db: Session, *, snap: dict | None = None) -> dict:
    cfg = get_or_create_settings(db)
    live = snap if snap is not None else collector.snapshot(recent_limit=0)
    baseline, baseline_source = _load_baseline(db)

    dos_findings: list[dict] = []
    for row in live["top_ips"]:
        if row["requests"] >= cfg.dos_single_ip_threshold:
            ratio = row["requests"] / max(1, cfg.dos_single_ip_threshold)
            severity = "critical" if ratio >= 2.0 else "high" if ratio >= 1.3 else "medium"
            dos_findings.append(
                {
                    "source_ip": row["ip_address"],
                    "requests": row["requests"],
                    "error_rate": row["error_rate"],
                    "simulated": row["simulated"],
                    "severity": severity,
                    "reason": (
                        f"Single IP sent {row['requests']} reqs in {live['window_seconds']}s "
                        f"(threshold: {cfg.dos_single_ip_threshold})"
                    ),
                }
            )

    ddos_findings: list[dict] = []
    rps = live["requests_per_sec"]
    unique_ips = live["unique_ips"]
    err_rate = live["error_rate"]
    if rps >= cfg.ddos_rps_threshold and unique_ips >= cfg.ddos_min_unique_ips:
        severity = "critical" if rps >= cfg.ddos_rps_threshold * 1.8 else "high"
        ddos_findings.append(
            {
                "rule": "distributed_volume",
                "severity": severity,
                "requests_per_sec": rps,
                "unique_ips": unique_ips,
                "error_rate": err_rate,
                "reason": (
                    f"Distributed spike: {rps:.2f} req/s from {unique_ips} unique IPs "
                    f"(thresholds: {cfg.ddos_rps_threshold:.2f} req/s, {cfg.ddos_min_unique_ips} IPs)"
                ),
            }
        )
    if err_rate >= cfg.error_rate_threshold and live["total_requests_window"] >= 15:
        severity = "high" if err_rate >= min(0.95, cfg.error_rate_threshold + 0.25) else "medium"
        ddos_findings.append(
            {
                "rule": "error_surge",
                "severity": severity,
                "requests_per_sec": rps,
                "unique_ips": unique_ips,
                "error_rate": err_rate,
                "reason": (
                    f"Elevated error rate: {err_rate * 100:.1f}% across {live['total_requests_window']} reqs "
                    f"(threshold: {cfg.error_rate_threshold * 100:.0f}%)"
                ),
            }
        )

    feature_values = {
        "requests_per_sec": float(rps),
        "unique_ips": float(unique_ips),
        "error_rate": float(err_rate),
        "avg_latency_ms": float(live["avg_latency_ms"]),
        "path_entropy": float(live["path_entropy"]),
    }

    feature_breakdown: list[dict] = []
    weighted_sum = 0.0
    for name, weight in _FEATURE_WEIGHTS.items():
        val = feature_values[name]
        mean = float(baseline[name]["mean"])
        std = max(float(baseline[name]["std"]), 1e-3)
        # For path_entropy, both sudden drops (targeted endpoint flood) and spikes (scanner) can indicate anomaly
        z_score = abs(val - mean) / std if name == "path_entropy" else max(0.0, (val - mean) / std)
        score = _sigmoid_score(z_score)
        contribution = round(score * weight, 4)
        weighted_sum += contribution
        feature_breakdown.append(
            {
                "feature": name,
                "value": round(val, 3),
                "baseline_mean": round(mean, 3),
                "z_score": round(z_score, 2),
                "score": round(score, 3),
                "weight": weight,
                "contribution": contribution,
            }
        )

    # Boost overall score slightly when deterministic DoS/DDoS rules also trigger
    rule_boost = 0.0
    if ddos_findings:
        rule_boost = max(rule_boost, 0.25 if any(f["severity"] == "critical" for f in ddos_findings) else 0.16)
    if dos_findings:
        rule_boost = max(rule_boost, 0.18 if any(f["severity"] == "critical" for f in dos_findings) else 0.12)

    overall_score = round(min(1.0, weighted_sum + rule_boost), 3) if live["total_requests_window"] > 0 else 0.0
    if overall_score >= 0.80:
        threat_level = "critical"
    elif overall_score >= cfg.anomaly_score_threshold:
        threat_level = "suspicious"
    elif overall_score >= 0.35:
        threat_level = "elevated"
    else:
        threat_level = "normal"

    ml_model = load_model()
    ml_prediction = None
    if ml_model is not None and live["total_requests_window"] > 0:
        ml_prediction = predict_rows(ml_model, [feature_values])[0]

    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "detection_enabled": cfg.detection_enabled,
        "auto_mitigate": cfg.auto_mitigate,
        "baseline_source": baseline_source,
        "overall_score": overall_score,
        "statistical_score": overall_score,
        "ml_model_status": "ready" if ml_model is not None else "unavailable",
        "ml_prediction": ml_prediction,
        "threat_level": threat_level,
        "dos_findings": dos_findings,
        "ddos_findings": ddos_findings,
        "feature_breakdown": feature_breakdown,
        "thresholds": {
            "dos_single_ip_threshold": cfg.dos_single_ip_threshold,
            "ddos_rps_threshold": cfg.ddos_rps_threshold,
            "ddos_min_unique_ips": cfg.ddos_min_unique_ips,
            "error_rate_threshold": cfg.error_rate_threshold,
            "anomaly_score_threshold": cfg.anomaly_score_threshold,
        },
        "window_metrics": {
            "requests_per_sec": rps,
            "unique_ips": unique_ips,
            "error_rate": err_rate,
            "avg_latency_ms": live["avg_latency_ms"],
            "path_entropy": live["path_entropy"],
            "total_requests_window": live["total_requests_window"],
        },
    }


def _has_recent_open_alert(db: Session, alert_type: str, source_ip: str | None) -> bool:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
    query = select(SecurityAlert.id).where(
        SecurityAlert.alert_type == alert_type,
        SecurityAlert.status == "open",
        SecurityAlert.created_at >= cutoff,
    )
    if source_ip is None:
        query = query.where(SecurityAlert.source_ip.is_(None))
    else:
        query = query.where(SecurityAlert.source_ip == source_ip)
    return db.scalar(query.limit(1)) is not None


def _ensure_incident(db: Session, title: str, severity: str, summary: str) -> bool:
    existing = db.scalar(
        select(Incident.id).where(
            Incident.title == title,
            Incident.status == "open",
        ).limit(1)
    )
    if existing is not None:
        return False
    db.add(Incident(title=title, severity=severity, status="open", summary=summary))
    return True


def run_detection_cycle(db: Session, *, actor: str = "system") -> dict:
    evaluation = evaluate_traffic(db)
    cfg = get_or_create_settings(db)
    alerts_created = 0
    incidents_created = 0
    auto_blocked: list[str] = []
    mitigation_pending: list[str] = []

    if not cfg.detection_enabled:
        return {
            "evaluation": evaluation,
            "alerts_created": 0,
            "incidents_created": 0,
            "auto_blocked": [],
            "mitigation_pending": [],
        }

    for finding in evaluation["dos_findings"]:
        src = finding["source_ip"]
        if not _has_recent_open_alert(db, "dos", src):
            db.add(
                SecurityAlert(
                    severity=finding["severity"],
                    alert_type="dos",
                    source_ip=src,
                    message=finding["reason"],
                    status="open",
                )
            )
            alerts_created += 1
        if finding["severity"] in ("high", "critical"):
            if _ensure_incident(db, f"DoS activity from {src}", finding["severity"], finding["reason"]):
                incidents_created += 1
        if cfg.auto_mitigate and not finding["simulated"] and not _is_non_routable_safe_ip(src):
            if db.scalar(select(BlockedIP.id).where(BlockedIP.ip_address == src)) is None:
                try:
                    block_entry = BlockedIP(ip_address=src, reason=f"Auto-blocked: {finding['reason']}")
                    with db.begin_nested():
                        db.add(block_entry)
                        write_audit_log(db, actor, "mitigation.auto_ip_blocked", src, finding["reason"])
                        db.flush()
                    if enforcement_status(block_entry) == "enforced":
                        auto_blocked.append(src)
                    else:
                        mitigation_pending.append(src)
                except IntegrityError:
                    pass

    for finding in evaluation["ddos_findings"]:
        if not _has_recent_open_alert(db, "ddos", None):
            db.add(
                SecurityAlert(
                    severity=finding["severity"],
                    alert_type="ddos",
                    source_ip=None,
                    message=finding["reason"],
                    status="open",
                )
            )
            alerts_created += 1
        if finding["severity"] in ("high", "critical"):
            title = "Distributed DDoS surge" if finding["rule"] == "distributed_volume" else "Traffic error surge"
            if _ensure_incident(db, title, finding["severity"], finding["reason"]):
                incidents_created += 1

    if evaluation["overall_score"] >= cfg.anomaly_score_threshold:
        if not _has_recent_open_alert(db, "anomaly", None):
            db.add(
                SecurityAlert(
                    severity="critical" if evaluation["overall_score"] >= 0.8 else "high",
                    alert_type="anomaly",
                    source_ip=None,
                    message=(
                        f"Statistical anomaly score reached {evaluation['statistical_score']:.2f} "
                        f"({evaluation['threat_level']})"
                    ),
                    status="open",
                )
            )
            alerts_created += 1

    prediction = evaluation["ml_prediction"]
    if prediction and prediction["is_anomaly"] and not _has_recent_open_alert(db, "ml_anomaly", None):
        db.add(
            SecurityAlert(
                severity="high",
                alert_type="ml_anomaly",
                source_ip=None,
                message=f"Isolation Forest predicted anomalous traffic (decision score {prediction['anomaly_score']:.6f})",
                status="open",
            )
        )
        alerts_created += 1

    if alerts_created or incidents_created or auto_blocked or mitigation_pending:
        write_audit_log(
            db,
            actor,
            "detection.cycle_triggered",
            evaluation["threat_level"],
            f"alerts={alerts_created}, incidents={incidents_created}, auto_blocked={len(auto_blocked)}, mitigation_pending={len(mitigation_pending)}",
        )
        db.commit()

    return {
        "evaluation": evaluation,
        "alerts_created": alerts_created,
        "incidents_created": incidents_created,
        "auto_blocked": auto_blocked,
        "mitigation_pending": mitigation_pending,
    }
