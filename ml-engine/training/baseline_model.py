"""Generate the synthetic statistical fallback baseline, not the ML model.

This file is a representative reference for the existing weighted statistical
score. Train the Isolation Forest separately from measured traffic using
ml-engine/training/train_isolation_forest.py.

Run from repo root:
    python ml-engine/training/baseline_model.py
"""
from datetime import datetime, timezone
import json
import math
from pathlib import Path

OUT_PATH = Path(__file__).parents[1] / "saved_models" / "baseline_stats.json"


def _mean_std(values: list[float], min_std: float) -> dict[str, float]:
    mean = sum(values) / len(values)
    var = sum((v - mean) ** 2 for v in values) / len(values)
    return {"mean": round(mean, 4), "std": round(max(math.sqrt(var), min_std), 4)}


def main() -> None:
    # Representative normal baseline traffic samples
    samples = {
        "requests_per_sec": [0.15, 0.22, 0.30, 0.35, 0.28, 0.40, 0.25, 0.32, 0.27, 0.31],
        "unique_ips": [2.0, 3.0, 4.0, 3.0, 2.0, 5.0, 3.0, 4.0, 2.0, 3.0],
        "error_rate": [0.02, 0.04, 0.05, 0.03, 0.06, 0.04, 0.02, 0.05, 0.04, 0.03],
        "avg_latency_ms": [18.0, 22.0, 25.0, 28.0, 20.0, 31.0, 24.0, 26.0, 19.0, 23.0],
        "path_entropy": [1.55, 1.68, 1.72, 1.60, 1.50, 1.75, 1.64, 1.70, 1.58, 1.66],
    }
    min_stds = {
        "requests_per_sec": 0.35,
        "unique_ips": 3.0,
        "error_rate": 0.08,
        "avg_latency_ms": 20.0,
        "path_entropy": 0.45,
    }
    artifact = {
        "model_type": "zscore_weighted_ensemble",
        "source": "representative_synthetic_reference_samples",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sample_count": len(samples["requests_per_sec"]),
        "features": {k: _mean_std(v, min_stds[k]) for k, v in samples.items()},
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(f"Saved baseline artifact to {OUT_PATH}")


if __name__ == "__main__":
    main()
