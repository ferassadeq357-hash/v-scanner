#!/usr/bin/env python3
"""Classify one input string with the trained Random Forest model.

Called by PHP (includes/ml_classifier.php). The payload is read from standard
input, so it never passes through a shell command line.

    echo "' OR '1'='1" | python ml/predict.py
    python ml/predict.py --text "<img src=x onerror=alert(1)>"

Prints one JSON object, for example:
    {"label": "SQLi", "label_id": 1, "confidence": 98.0, "probabilities": {...},
     "features": {"special_char_ratio": 0.364, "sql_keyword_count": 1, ...}}
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from features import FEATURE_NAMES, extract_features  # noqa: E402

DEFAULT_MODEL = HERE / "artifacts" / "rf_model.npz"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--text", help="Text to classify; reads stdin when omitted")
    args = parser.parse_args()

    if args.text is not None:
        text = args.text
    else:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        text = sys.stdin.read()

    if not args.model.is_file():
        print(json.dumps({"error": "model_not_found"}))
        return 2
    try:
        from forest_export import ExportedForest
        forest = ExportedForest(args.model)
        class_names = forest.class_names
        vector = extract_features(text)
        probabilities = forest.predict_proba(vector)
        label = int(probabilities.argmax())
    except Exception as exc:  # fail closed: PHP treats any error as "block"
        print(json.dumps({"error": type(exc).__name__}))
        return 2

    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps({
        "label": class_names[label],          # Benign / SQLi / XSS (read by includes/ml_classifier.php)
        "label_id": label,                    # 0 / 1 / 2 as in the report's sequence diagram
        "confidence": round(float(probabilities[label]) * 100, 2),   # percent
        "probabilities": {name: round(float(p) * 100, 2) for name, p in zip(class_names, probabilities)},
        "features": dict(zip(FEATURE_NAMES, vector)),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
