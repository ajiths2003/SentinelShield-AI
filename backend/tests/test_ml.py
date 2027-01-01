import csv
from pathlib import Path
import subprocess
import sys

import pytest

from app.detection.ml import (
    FEATURE_NAMES,
    labeled_metrics,
    load_model,
    predict_rows,
    save_model,
    train_isolation_forest,
)


def normal_rows(count: int = 40) -> list[dict[str, float]]:
    return [
        {
            "requests_per_sec": 0.4 + (index % 5) * 0.02,
            "unique_ips": 3 + index % 3,
            "error_rate": 0.02 + (index % 4) * 0.01,
            "avg_latency_ms": 20 + index % 6,
            "path_entropy": 1.5 + (index % 5) * 0.04,
        }
        for index in range(count)
    ]


def test_isolation_forest_persists_and_detects_extreme_outlier(tmp_path: Path):
    model_path = tmp_path / "detector.joblib"
    model = train_isolation_forest(normal_rows())
    metadata = save_model(model, model_path)
    loaded = load_model(model_path)
    assert loaded is not None
    assert metadata["model_type"] == "isolation_forest"
    assert metadata["feature_names"] == list(FEATURE_NAMES)

    outlier = dict.fromkeys(FEATURE_NAMES, 10_000.0)
    assert predict_rows(loaded, [outlier])[0]["is_anomaly"] is True


def test_missing_model_is_reported_as_unavailable(tmp_path: Path):
    assert load_model(tmp_path / "missing.joblib") is None


def test_labeled_metrics_count_false_positives_and_do_not_invent_accuracy():
    metrics = labeled_metrics([0, 0, 1, 1], [1, 0, 1, 0])
    assert metrics == {
        "samples": 4,
        "true_positive": 1,
        "false_positive": 1,
        "false_negative": 1,
        "true_negative": 1,
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
    }


def test_training_rejects_too_few_samples_and_missing_features():
    with pytest.raises(ValueError, match="At least 10"):
        train_isolation_forest(normal_rows(9))
    with pytest.raises(ValueError, match="Missing traffic features"):
        train_isolation_forest([{"requests_per_sec": 1.0}] * 10)


def test_training_and_evaluation_scripts_use_supplied_csvs(tmp_path: Path):
    project_root = Path(__file__).parents[2]
    training_csv = tmp_path / "measured_normal.csv"
    with training_csv.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=FEATURE_NAMES)
        writer.writeheader()
        writer.writerows(normal_rows())

    model_path = tmp_path / "trained_detector.joblib"
    training = subprocess.run(
        [
            sys.executable,
            str(project_root / "ml-engine" / "training" / "train_isolation_forest.py"),
            str(training_csv),
            "--model-path",
            str(model_path),
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert training.returncode == 0, training.stderr
    assert "Trained Isolation Forest from 40 supplied traffic windows" in training.stdout
    assert model_path.is_file()

    evaluation_csv = tmp_path / "labeled_holdout.csv"
    with evaluation_csv.open("w", newline="", encoding="utf-8") as output:
        fields = [*FEATURE_NAMES, "is_anomaly"]
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for row in normal_rows(4):
            writer.writerow({**row, "is_anomaly": 0})
        writer.writerow({**dict.fromkeys(FEATURE_NAMES, 10_000.0), "is_anomaly": 1})

    evaluation = subprocess.run(
        [
            sys.executable,
            str(project_root / "ml-engine" / "evaluation" / "evaluate_isolation_forest.py"),
            str(evaluation_csv),
            "--model-path",
            str(model_path),
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert evaluation.returncode == 0, evaluation.stderr
    assert "Evaluation metrics from the supplied labeled data" in evaluation.stdout
    assert "false_positive:" in evaluation.stdout
    assert "accuracy:" not in evaluation.stdout