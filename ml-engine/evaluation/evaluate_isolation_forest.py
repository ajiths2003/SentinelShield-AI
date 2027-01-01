"""Evaluate a persisted Isolation Forest against operator-labeled CSV data."""
import argparse
import csv
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parents[2] / "backend"))
from app.detection.ml import FEATURE_NAMES, MODEL_PATH, labeled_metrics, load_model, predict_rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path, help="Labeled CSV with is_anomaly: 0 normal, 1 anomaly")
    parser.add_argument("--model-path", type=Path, default=MODEL_PATH)
    args = parser.parse_args()

    model = load_model(args.model_path)
    if model is None:
        parser.error(f"No valid trained model found at {args.model_path}; train one first")
    with args.csv_path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        required = {*FEATURE_NAMES, "is_anomaly"}
        if not required.issubset(reader.fieldnames or []):
            parser.error(f"Evaluation CSV must contain: {', '.join(sorted(required))}")
        data = list(reader)
    if not data:
        parser.error("Evaluation CSV contains no labeled samples")
    rows = [{name: float(row[name]) if row[name].strip() else float("nan") for name in FEATURE_NAMES} for row in data]
    expected = [int(row["is_anomaly"]) for row in data]
    if any(label not in (0, 1) for label in expected):
        parser.error("is_anomaly labels must be 0 (normal) or 1 (anomaly)")
    predicted = [int(result["is_anomaly"]) for result in predict_rows(model, rows)]
    print("Evaluation metrics from the supplied labeled data:")
    for name, value in labeled_metrics(expected, predicted).items():
        print(f"{name}: {value}")


if __name__ == "__main__":
    main()