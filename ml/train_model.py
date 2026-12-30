#!/usr/bin/env python3
"""Train a character n-gram Naive Bayes model from the project's labeled CSVs."""

from __future__ import annotations

import argparse
import array
import csv
import gzip
import json
import math
import random
import sys
import zlib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASETS = [
    ROOT / "SQLInjection_XSS_MixDataset.1.0.0.csv",
    ROOT / "SQLInjection_XSS_CommandInjection_MixDataset.1.0.0.csv",
]
DEFAULT_MODEL = Path(__file__).resolve().parent / "artifacts" / "payload_classifier.json.gz"
LABEL_COLUMNS = ("SQLInjection", "XSS", "CommandInjection", "Normal")
NGRAM_MIN = 2
NGRAM_MAX = 5
MAX_TEXT_LENGTH = 2000


def label_row(row: dict[str, Optional[str]]) -> Optional[str]:
    """Return the single active label; omit ambiguous multi-label records."""
    active: list[str] = []
    for label in LABEL_COLUMNS:
        raw = (row.get(label) or "0").strip()
        try:
            if float(raw) > 0:
                active.append(label)
        except ValueError:
            return None
    if len(active) > 1:
        return None
    return active[0] if active else "Normal"


def hashed_features(text: str, feature_count: int) -> Counter[int]:
    """Count hashed character n-grams with a stable, standard-library hash."""
    value = text[:MAX_TEXT_LENGTH].lower()
    counts: Counter[int] = Counter()
    mask = feature_count - 1
    for size in range(NGRAM_MIN, NGRAM_MAX + 1):
        for start in range(max(0, len(value) - size + 1)):
            index = zlib.crc32(value[start:start + size].encode("utf-8")) & mask
            counts[index] += 1
    return counts


def read_balanced_sample(
    paths: list[Path], per_class: int, seed: int
) -> tuple[list[str], list[str], Counter[str]]:
    """Stream large CSVs and retain a deterministic reservoir per class."""
    rng = random.Random(seed)
    samples: dict[str, list[str]] = defaultdict(list)
    seen: Counter[str] = Counter()

    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"Dataset not found: {path}")
        with path.open("r", encoding="utf-8-sig", newline="", errors="replace") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames or "Sentence" not in reader.fieldnames:
                raise ValueError(f"{path.name} must have a Sentence column")
            reader.fieldnames = [name.strip() if name else "" for name in reader.fieldnames]
            missing = set(LABEL_COLUMNS[:2]) - set(reader.fieldnames)
            if missing:
                raise ValueError(f"{path.name} is missing label columns: {', '.join(sorted(missing))}")

            for row in reader:
                text = (row.get("Sentence") or "").strip()
                label = label_row(row)
                if not text or label is None:
                    continue
                seen[label] += 1
                bucket = samples[label]
                if len(bucket) < per_class:
                    bucket.append(text)
                else:
                    slot = rng.randrange(seen[label])
                    if slot < per_class:
                        bucket[slot] = text

    texts: list[str] = []
    labels: list[str] = []
    for label in LABEL_COLUMNS:
        texts.extend(samples[label])
        labels.extend([label] * len(samples[label]))
    return texts, labels, seen


def train_counts(
    examples: list[tuple[str, str]], labels: list[str], feature_count: int
) -> tuple[dict[str, array.array], dict[str, int]]:
    """Fit multinomial feature counts for each class."""
    feature_counts = {label: array.array("I", [0]) * feature_count for label in labels}
    document_counts = Counter(label for _, label in examples)
    for text, label in examples:
        counts = hashed_features(text, feature_count)
        class_counts = feature_counts[label]
        for index, count in counts.items():
            class_counts[index] += count
    return feature_counts, dict(document_counts)


def predict_one(
    text: str,
    labels: list[str],
    feature_counts: dict[str, dict[int, int]],
    document_counts: dict[str, int],
    feature_totals: dict[str, int],
    feature_count: int,
    alpha: float,
) -> tuple[str, dict[str, float]]:
    """Predict a class and return log scores (not probabilities)."""
    features = hashed_features(text, feature_count)
    total_documents = sum(document_counts.values())
    scores: dict[str, float] = {}
    for label in labels:
        score = math.log(document_counts[label] / total_documents)
        denominator = feature_totals[label] + alpha * feature_count
        counts = feature_counts[label]
        for index, amount in features.items():
            likelihood = (counts.get(index, 0) + alpha) / denominator
            score += amount * math.log(likelihood)
        scores[label] = score
    return max(scores, key=scores.get), scores


def evaluate(
    examples: list[tuple[str, str]],
    labels: list[str],
    feature_counts: dict[str, array.array],
    document_counts: dict[str, int],
    feature_count: int,
    alpha: float,
) -> None:
    """Print per-class precision, recall, and F1 for the held-out sample."""
    sparse_counts = {
        label: {index: count for index, count in enumerate(feature_counts[label]) if count}
        for label in labels
    }
    totals = {label: sum(feature_counts[label]) for label in labels}
    matrix: dict[str, Counter[str]] = {label: Counter() for label in labels}
    correct = 0
    for text, expected in examples:
        predicted, _ = predict_one(
            text, labels, sparse_counts, document_counts, totals, feature_count, alpha
        )
        matrix[expected][predicted] += 1
        correct += predicted == expected

    support_total = sum(sum(matrix[label].values()) for label in labels)
    print(f"\nHeld-out accuracy: {correct / support_total:.3f}")
    print("Label                 precision    recall  f1-score   support")
    for label in labels:
        true_positive = matrix[label][label]
        support = sum(matrix[label].values())
        predicted_count = sum(matrix[other][label] for other in labels)
        precision = true_positive / predicted_count if predicted_count else 0.0
        recall = true_positive / support if support else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if precision + recall else 0.0
        print(f"{label:20s} {precision:9.3f} {recall:9.3f} {f1:9.3f} {support:9d}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("datasets", nargs="*", type=Path, default=DEFAULT_DATASETS,
                        help="Labeled CSV files (defaults to the two project datasets)")
    parser.add_argument("--per-class", type=int, default=5000,
                        help="Maximum balanced examples retained per label (default: 5000)")
    parser.add_argument("--features", type=int, default=65536,
                        help="Hashed feature count; must be a power of two (default: 65536)")
    parser.add_argument("--alpha", type=float, default=0.5,
                        help="Additive smoothing value (default: 0.5)")
    parser.add_argument("--seed", type=int, default=42, help="Sampling and split seed")
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL, help="Output model file")
    args = parser.parse_args()

    if args.per_class < 10:
        parser.error("--per-class must be at least 10")
    if args.features < 1024 or args.features & (args.features - 1):
        parser.error("--features must be a power of two of at least 1024")
    if args.alpha <= 0:
        parser.error("--alpha must be greater than zero")

    try:
        texts, labels, totals = read_balanced_sample(args.datasets, args.per_class, args.seed)
    except (OSError, ValueError) as exc:
        print(f"Dataset error: {exc}", file=sys.stderr)
        return 2

    grouped: dict[str, list[str]] = defaultdict(list)
    for text, label in zip(texts, labels):
        grouped[label].append(text)
    usable_labels = [label for label in LABEL_COLUMNS if len(grouped[label]) >= 2]
    if len(usable_labels) < 2:
        print("Need examples from at least two labels to train a classifier.", file=sys.stderr)
        return 2

    rng = random.Random(args.seed)
    training: list[tuple[str, str]] = []
    testing: list[tuple[str, str]] = []
    for label in usable_labels:
        values = grouped[label]
        rng.shuffle(values)
        test_size = max(1, round(len(values) * 0.2))
        testing.extend((text, label) for text in values[:test_size])
        training.extend((text, label) for text in values[test_size:])
        print(f"{label}: sampled {len(values):,} / {totals[label]:,} available")

    feature_counts, document_counts = train_counts(training, usable_labels, args.features)
    evaluate(testing, usable_labels, feature_counts, document_counts, args.features, args.alpha)

    sparse_counts = {
        label: [[index, count] for index, count in enumerate(feature_counts[label]) if count]
        for label in usable_labels
    }
    feature_totals = {label: sum(feature_counts[label]) for label in usable_labels}
    artifact = {
        "format_version": 1,
        "algorithm": "multinomial-naive-bayes-char-ngram-hashing",
        "labels": usable_labels,
        "feature_count": args.features,
        "ngram_min": NGRAM_MIN,
        "ngram_max": NGRAM_MAX,
        "max_text_length": MAX_TEXT_LENGTH,
        "alpha": args.alpha,
        "document_counts": document_counts,
        "feature_totals": feature_totals,
        "feature_counts": sparse_counts,
        "training_examples": len(training),
        "seed": args.seed,
    }
    args.model.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(args.model, "wt", encoding="utf-8") as handle:
        json.dump(artifact, handle, separators=(",", ":"))
    print(f"Saved model: {args.model}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
