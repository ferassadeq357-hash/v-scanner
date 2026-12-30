#!/usr/bin/env python3
"""Classify text with a model produced by train_model.py."""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

from train_model import DEFAULT_MODEL, predict_one


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL, help="Trained model file")
    parser.add_argument("--text", help="Text to classify; reads stdin when omitted")
    args = parser.parse_args()

    text = args.text if args.text is not None else sys.stdin.read()
    if not text.strip():
        parser.error("provide non-empty --text or pipe text through stdin")
    if not args.model.is_file():
        print(f"Model not found: {args.model}. Train it first with ml/train_model.py.", file=sys.stderr)
        return 2

    try:
        with gzip.open(args.model, "rt", encoding="utf-8") as handle:
            artifact = json.load(handle)
        if artifact.get("format_version") != 1:
            raise ValueError("unsupported model format")
        labels = artifact["labels"]
        feature_count = int(artifact["feature_count"])
        feature_counts = {
            label: {int(index): int(count) for index, count in artifact["feature_counts"][label]}
            for label in labels
        }
        prediction, scores = predict_one(
            text,
            labels,
            feature_counts,
            artifact["document_counts"],
            artifact["feature_totals"],
            feature_count,
            float(artifact["alpha"]),
        )
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"Could not load a valid model: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({"prediction": prediction, "decision_scores": scores}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
