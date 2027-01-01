from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Sequence

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES = (
    "requests_per_sec",
    "unique_ips",
    "error_rate",
    "avg_latency_ms",
    "path_entropy",
)
_BACKEND_ROOT = Path(__file__).resolve().parents[2]
_PROJECT_ROOT = _BACKEND_ROOT.parent if (_BACKEND_ROOT.parent / "ml-engine").is_dir() else _BACKEND_ROOT
MODEL_PATH = Path(os.environ.get("ML_MODEL_PATH", _PROJECT_ROOT / "ml-engine" / "saved_models" / "isolation_forest.joblib"))
METADATA_PATH = MODEL_PATH.with_suffix(".json")


def _feature_matrix(rows: Sequence[dict[str, float]]) -> np.ndarray:
    if not rows:
        raise ValueError("At least one traffic row is required")
    missing = [name for name in FEATURE_NAMES if any(name not in row for row in rows)]
    if missing:
        raise ValueError(f"Missing traffic features: {', '.join(missing)}")
    matrix = np.asarray([[float(row[name]) for name in FEATURE_NAMES] for row in rows], dtype=float)
    if np.isinf(matrix).any():
        raise ValueError("Traffic features cannot contain infinite values")
    return matrix


def train_isolation_forest(
    rows: Sequence[dict[str, float]],
    *,
    contamination: float = 0.05,
    random_state: int = 42,
) -> Pipeline:
    if len(rows) < 10:
        raise ValueError("At least 10 traffic windows are required to train the model")
    if not 0.001 <= contamination <= 0.5:
        raise ValueError("contamination must be between 0.001 and 0.5")

    pipeline = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            (
                "isolation_forest",
                IsolationForest(
                    contamination=contamination,
                    random_state=random_state,
                    n_estimators=200,
                ),
            ),
        ]
    )
    pipeline.fit(_feature_matrix(rows))
    pipeline.training_sample_count = len(rows)
    return pipeline


def save_model(model: Pipeline, model_path: Path = MODEL_PATH) -> dict:
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    metadata = {
        "model_type": "isolation_forest",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sample_count": model.training_sample_count,
        "feature_names": list(FEATURE_NAMES),
        "scikit_learn_version": __import__("sklearn").__version__,
    }
    model_path.with_suffix(".json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def load_model(model_path: Path = MODEL_PATH) -> Pipeline | None:
    if not model_path.is_file():
        return None
    try:
        model = joblib.load(model_path)
    except (OSError, ValueError, EOFError):
        return None
    return model if isinstance(model, Pipeline) else None


def predict_rows(model: Pipeline, rows: Sequence[dict[str, float]]) -> list[dict[str, float | bool]]:
    features = _feature_matrix(rows)
    predictions = np.asarray(model.predict(features))
    anomaly_scores = -np.asarray(model.decision_function(features), dtype=float)
    return [
        {"is_anomaly": int(prediction) == -1, "anomaly_score": round(float(score), 6)}
        for prediction, score in zip(predictions, anomaly_scores, strict=True)
    ]


def labeled_metrics(expected: Sequence[int], predicted: Sequence[int]) -> dict[str, float | int]:
    if len(expected) != len(predicted) or not expected:
        raise ValueError("Expected and predicted labels must have the same non-zero length")
    true_positive = sum(actual == 1 and estimate == 1 for actual, estimate in zip(expected, predicted, strict=True))
    false_positive = sum(actual == 0 and estimate == 1 for actual, estimate in zip(expected, predicted, strict=True))
    false_negative = sum(actual == 1 and estimate == 0 for actual, estimate in zip(expected, predicted, strict=True))
    true_negative = sum(actual == 0 and estimate == 0 for actual, estimate in zip(expected, predicted, strict=True))
    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "samples": len(expected),
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "true_negative": true_negative,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
    }