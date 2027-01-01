"""Train the traffic Isolation Forest from an operator-supplied normal CSV."""
import argparse
import csv
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parents[2] / "backend"))
from app.detection.ml import FEATURE_NAMES, MODEL_PATH, save_model, train_isolation_forest


def read_rows(path: Path) -> list[dict[str, float]]:
    with path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        if not set(FEATURE_NAMES).issubset(reader.fieldnames or []):
            raise ValueError(f"CSV must contain: {', '.join(FEATURE_NAMES)}")
        return [{name: float(row[name]) if row[name].strip() else float("nan") for name in FEATURE_NAMES} for row in reader]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path, help="CSV of measured normal traffic windows")
    parser.add_argument("--contamination", type=float, default=0.05)
    parser.add_argument("--model-path", type=Path, default=MODEL_PATH)
    args = parser.parse_args()

    rows = read_rows(args.csv_path)
    model = train_isolation_forest(rows, contamination=args.contamination)
    metadata = save_model(model, args.model_path)
    print(f"Trained Isolation Forest from {len(rows)} supplied traffic windows.")
    print(f"Model saved to {args.model_path}")
    print(f"Training metadata: {metadata}")


if __name__ == "__main__":
    main()