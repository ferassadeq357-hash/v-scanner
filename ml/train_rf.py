#!/usr/bin/env python3
"""Train the Random Forest classifier described in the report (Ch 2.5, 3.2.3).

Classes: 0 = Benign, 1 = SQL Injection, 2 = XSS.

Usage (from the FYP1 folder):
    python ml/train_rf.py
    python ml/train_rf.py --per-class 20000 --trees 300

Outputs:
    ml/artifacts/rf_model.npz      trained forest as NumPy arrays (loaded by
                                   ml/predict.py; avoids the 1.7 s scikit-learn
                                   import on every request)
    ml/artifacts/rf_model.joblib   the same model in scikit-learn format
    ml/artifacts/metrics.json      accuracy, precision, recall, F1, confusion
                                   matrix, cross-validation and feature
                                   importance (use these in Chapter 5)
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parent))
from features import FEATURE_NAMES, extract_features  # noqa: E402
from forest_export import export_forest  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
# The CommandInjection CSV already contains every row of the SQLi/XSS CSV, so
# only this file is read (rows labelled CommandInjection are out of scope).
DEFAULT_DATASET = ROOT / "SQLInjection_XSS_CommandInjection_MixDataset.1.0.0.csv"
ARTIFACTS = Path(__file__).resolve().parent / "artifacts"
CLASS_NAMES = ["Benign", "SQLi", "XSS"]
LABEL_TO_CLASS = {"Normal": 0, "SQLInjection": 1, "XSS": 2}

FIRST = ["Ahmad", "Siti", "John", "Mary", "Wei Ling", "Kumar", "Sean", "Aisyah", "Liam", "Nur",
         "Patrick", "Chloe", "Muhammad", "Farah", "D'Angelo", "Zoe", "Hafiz", "Mei", "Raj", "Anne-Marie"]
LAST = ["Abdullah", "Tan", "O'Brien", "Smith", "Lim", "Ali", "Murshed", "Wong", "Rahman", "Lee",
        "O'Connor", "Ng", "Hussein", "Garcia", "Chen", "Ismail", "Van der Berg", "Kaur", "Yusof", "Brown"]
WORDS = ["laptop", "cheap flights", "best phone 2026", "how to cook rice", "UTHM library hours",
         "python tutorial", "nasi lemak near me", "weather tomorrow", "final year project ideas",
         "machine learning course", "C++ vs Java", "rock & roll music", "50% off sale", "size: M/L",
         "I'm interested in the job", "Can't log in, please help!", "What's the price?",
         "Meeting at 3:00pm (room 2)", "Order #12345", "tom & jerry", "2 + 2 = 4", "rating >= 4 stars",
         "fish and chips", "select a colour", "update my address", "delete my old account please",
         "drop-off point: gate B", "where is the union building?", "order by price", "from KL to JB"]
DOMAINS = ["gmail.com", "uthm.edu.my", "yahoo.com", "outlook.com", "student.uthm.edu.my"]


def synthetic_benign(count: int, seed: int) -> list[str]:
    """Realistic short form inputs (names, emails, searches, IDs ...).

    The dataset's Normal class is made of long movie reviews, which do not look
    like typical login/registration/search inputs. These samples teach the
    model that apostrophes in names or words like "select"/"order by" in plain
    text are not attacks, reducing false positives.
    """
    rng = random.Random(seed)
    out: set[str] = set()
    makers = [
        lambda: f"{rng.choice(FIRST)} {rng.choice(LAST)}",
        lambda: f"{rng.choice(FIRST).lower().replace(' ', '.')}.{rng.choice(LAST).lower().replace(' ', '').replace(chr(39), '')}{rng.randint(1, 999)}@{rng.choice(DOMAINS)}",
        lambda: rng.choice(WORDS),
        lambda: f"{rng.choice(WORDS)} {rng.choice(WORDS)}",
        lambda: f"AI{rng.randint(200000, 239999)}",
        lambda: f"01{rng.randint(0, 9)}-{rng.randint(1000000, 9999999)}",
        lambda: f"{rng.randint(1, 28):02d}/{rng.randint(1, 12):02d}/{rng.randint(1990, 2026)}",
        lambda: f"No. {rng.randint(1, 200)}, Jalan {rng.choice(LAST)} {rng.randint(1, 20)}, {rng.randint(10000, 99999)} Batu Pahat",
        lambda: "".join(rng.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*") for _ in range(rng.randint(8, 16))),
        lambda: str(rng.randint(0, 100000)),
        lambda: f"Hi, my name is {rng.choice(FIRST)}. I'd like to ask about {rng.choice(WORDS)}.",
        lambda: f"{rng.choice(LAST)}, {rng.choice(FIRST)} (ID: {rng.randint(1, 9999)})",
        lambda: f"{rng.choice(FIRST).split()[0].lower()}{rng.choice(['', '.', '_', '-'])}{rng.choice(LAST).split()[0].lower().replace(chr(39), '')}@{rng.choice(DOMAINS)}",
        lambda: f"{rng.choice(FIRST).split()[0].lower()}@{rng.choice(DOMAINS)}",
        lambda: f"https://www.{rng.choice(['uthm.edu.my', 'google.com', 'example.org', 'shopee.com.my'])}/{rng.choice(['', 'search', 'products/item', 'news'])}?id={rng.randint(1, 999)}&page={rng.randint(1, 9)}",
        lambda: f"@{rng.choice(FIRST).split()[0].lower()}_{rng.randint(1, 99)}",
        lambda: f"{rng.choice(['http', 'https'])}://{rng.choice(['', 'www.', 'portal.', 'author.'])}{rng.choice(['uthm.edu.my', 'github.com', 'example.com', 'mydomain.my', 'youtube.com'])}{rng.choice(['', '/', '/news', '/a/b/c', '/index.php', '/watch'])}{rng.choice(['', '?id=' + str(rng.randint(1, 999)), '?q=' + rng.choice(WORDS).replace(' ', '+'), '?v=' + str(rng.randint(10**5, 10**6)) + '&t=' + str(rng.randint(1, 99))])}",
        lambda: f"RM{rng.randint(1, 999)}.{rng.randint(0, 99):02d}",
    ]
    while len(out) < count:
        out.add(rng.choice(makers)())
    return list(out)


COLS = ["username", "password", "email", "id", "name", "table_name", "column_name", "@@version", "user()", "database()", "null", "1", "2", "3"]
TABLES = ["users", "admin", "accounts", "members", "information_schema.tables", "information_schema.columns", "mysql.user", "orders", "login"]


def synthetic_sqli(count: int, seed: int) -> list[str]:
    """SQL injection templates missing from the dataset.

    Almost every dataset SQLi sample contains a quote, comment or bracket, so
    plain attacks such as "1 UNION SELECT username,password FROM users" or
    "1; DROP TABLE users" were not learned. These templates add them (data
    augmentation; documented as such in the report).
    """
    rng = random.Random(seed)
    def cols() -> str:
        return ",".join(rng.sample(COLS, rng.randint(1, 4)))
    def pre() -> str:
        return rng.choice(["1", "0", "-1", str(rng.randint(1, 999)), "1'", "1\"", "x'", "abc", "1)", "1')"])
    def post() -> str:
        return rng.choice(["", "", " --", " -- -", "#", " /*", ";", " LIMIT 1", " limit 0,1"])
    def kw(word: str) -> str:
        return rng.choice([word.upper(), word.lower(), word.capitalize(), "/**/".join(word.upper()) if rng.random() < 0.05 else word.upper()])
    makers = [
        lambda: f"{pre()} {kw('union')} {kw('select')} {cols()} {kw('from')} {rng.choice(TABLES)}{post()}",
        lambda: f"{pre()} {kw('union')} {kw('all')} {kw('select')} {cols()}{post()}",
        lambda: f"{pre()}{rng.choice([';', '; '])}{kw('drop')} {kw('table')} {rng.choice(TABLES)}{post()}",
        lambda: f"{pre()}{rng.choice([';', '; '])}{kw('delete')} {kw('from')} {rng.choice(TABLES)}{post()}",
        lambda: f"{pre()}{rng.choice([';', '; '])}{kw('update')} {rng.choice(TABLES)} {kw('set')} {rng.choice(COLS[:5])}='x'{post()}",
        lambda: f"{pre()}{rng.choice([';', '; '])}{kw('insert')} {kw('into')} {rng.choice(TABLES)} {kw('values')}('a','b'){post()}",
        lambda: f"{pre()} {kw('or')} {rng.randint(1, 9)}={rng.randint(1, 9)}{post()}",
        lambda: f"{pre()} {kw('and')} {kw('sleep')}({rng.randint(1, 10)}){post()}",
        lambda: f"{pre()} {kw('and')} ({kw('select')} {kw('count')}(*) {kw('from')} {rng.choice(TABLES)})>0{post()}",
        lambda: f"{pre()} {kw('order')} {kw('by')} {rng.randint(1, 20)}{post()}",
        lambda: f"{rng.choice(COLS[:5])}={pre()} {kw('union')} {kw('select')} {cols()}{post()}",
        lambda: f"{pre()} {kw('and')} {kw('extractvalue')}(1,{kw('concat')}(0x7e,({kw('select')} {rng.choice(COLS[6:10])})))",
    ]
    out: set[str] = set()
    while len(out) < count:
        out.add(rng.choice(makers)())
    return list(out)


def read_dataset(path: Path, per_class: int, seed: int) -> tuple[list[str], list[int]]:
    """Read the CSV, keep single-label Normal/SQLi/XSS rows, sample per class."""
    buckets: dict[int, list[str]] = {0: [], 1: [], 2: []}
    seen: set[str] = set()
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            text = (row.get("Sentence") or "").strip()
            if not text or text in seen:
                continue
            active = [name for name in ("SQLInjection", "XSS", "CommandInjection", "Normal")
                      if (row.get(name) or "0").strip() not in ("", "0", "0.0")]
            if len(active) != 1 or active[0] not in LABEL_TO_CLASS:
                continue
            seen.add(text)
            buckets[LABEL_TO_CLASS[active[0]]].append(text)
    rng = random.Random(seed)
    texts: list[str] = []
    labels: list[int] = []
    for cls, items in buckets.items():
        rng.shuffle(items)
        chosen = items[:per_class]
        print(f"  {CLASS_NAMES[cls]:7s}: {len(chosen):,} sampled of {len(items):,} unique rows")
        texts.extend(chosen)
        labels.extend([cls] * len(chosen))
    return texts, labels


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--per-class", type=int, default=15000)
    parser.add_argument("--synthetic-benign", type=int, default=6000)
    parser.add_argument("--synthetic-sqli", type=int, default=3000)
    parser.add_argument("--trees", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print(f"Reading {args.dataset.name} ...")
    texts, labels = read_dataset(args.dataset, args.per_class, args.seed)
    extra = synthetic_benign(args.synthetic_benign, args.seed)
    print(f"  Benign : +{len(extra):,} realistic short form inputs")
    texts += extra
    labels += [0] * len(extra)
    extra_sqli = synthetic_sqli(args.synthetic_sqli, args.seed)
    print(f"  SQLi   : +{len(extra_sqli):,} generated SQLi templates")
    dataset_count = len(texts) - len(extra)
    texts += extra_sqli
    labels += [1] * len(extra_sqli)
    origin = np.array([1] * dataset_count + [0] * (len(extra) + len(extra_sqli)))  # 1 = original CSV row

    print("Extracting features ...")
    X = np.array([extract_features(t) for t in texts], dtype=np.float32)
    y = np.array(labels)

    X_train, X_test, y_train, y_test, _, origin_test = train_test_split(
        X, y, origin, test_size=0.2, stratify=y, random_state=args.seed)

    model = RandomForestClassifier(
        n_estimators=args.trees, max_depth=None, min_samples_leaf=2,
        class_weight="balanced", n_jobs=-1, random_state=args.seed)

    print(f"Training Random Forest ({args.trees} trees) on {len(X_train):,} samples ...")
    started = time.perf_counter()
    model.fit(X_train, y_train)
    train_seconds = time.perf_counter() - started

    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=CLASS_NAMES, output_dict=True, digits=4)
    matrix = confusion_matrix(y_test, y_pred).tolist()

    # Accuracy on original-dataset rows only (no generated samples).
    only = origin_test == 1
    dataset_pred = y_pred[only]
    dataset_accuracy = accuracy_score(y_test[only], dataset_pred)
    dataset_report = classification_report(y_test[only], dataset_pred, target_names=CLASS_NAMES, output_dict=True, digits=4)

    # Separate false-positive check on unseen realistic benign inputs.
    fresh_benign = [t for t in synthetic_benign(2000, args.seed + 1000) if t not in set(extra)]
    fp_pred = model.predict(np.array([extract_features(t) for t in fresh_benign], dtype=np.float32))
    false_positive_rate = float((fp_pred != 0).mean()) if len(fresh_benign) else 0.0

    print("Running 5-fold cross-validation ...")
    cv = cross_val_score(
        RandomForestClassifier(n_estimators=100, class_weight="balanced", n_jobs=-1, random_state=args.seed),
        X, y, cv=StratifiedKFold(5, shuffle=True, random_state=args.seed), scoring="f1_macro")

    started = time.perf_counter()
    for row in X_test[:500]:
        model.predict(row.reshape(1, -1))
    latency_ms = (time.perf_counter() - started) / min(500, len(X_test)) * 1000

    importance = sorted(zip(FEATURE_NAMES, model.feature_importances_.tolist()), key=lambda p: p[1], reverse=True)

    print(f"\nHeld-out accuracy: {accuracy:.4f}")
    print(classification_report(y_test, y_pred, target_names=CLASS_NAMES, digits=4))
    print("Confusion matrix (rows = actual, cols = predicted):", CLASS_NAMES)
    for name, row in zip(CLASS_NAMES, matrix):
        print(f"  {name:7s} {row}")
    print(f"Accuracy on original dataset rows only: {dataset_accuracy:.4f}  (macro F1 {dataset_report['macro avg']['f1-score']:.4f})")
    print(f"5-fold CV macro F1: {cv.mean():.4f} (+/- {cv.std():.4f})")
    print(f"False-positive rate on {len(fresh_benign)} unseen realistic benign inputs: {false_positive_rate:.4f}")
    print(f"Average prediction time per request: {latency_ms:.2f} ms")
    print("Top features:")
    for name, value in importance[:8]:
        print(f"  {name:22s} {value:.4f}")

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    export_forest(model, FEATURE_NAMES, CLASS_NAMES, ARTIFACTS / "rf_model.npz")
    joblib.dump({"model": model, "feature_names": FEATURE_NAMES, "class_names": CLASS_NAMES},
                ARTIFACTS / "rf_model.joblib", compress=3)
    metrics = {
        "algorithm": "RandomForestClassifier",
        "trees": args.trees,
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "train_seconds": round(train_seconds, 2),
        "accuracy": round(accuracy, 4),
        "per_class": {k: {m: round(v, 4) for m, v in report[k].items()} for k in CLASS_NAMES},
        "macro_avg": {m: round(v, 4) for m, v in report["macro avg"].items()},
        "confusion_matrix": {"labels": CLASS_NAMES, "matrix": matrix},
        "dataset_only_accuracy": round(dataset_accuracy, 4),
        "dataset_only_macro_avg": {m: round(v, 4) for m, v in dataset_report["macro avg"].items()},
        "cv_macro_f1_mean": round(float(cv.mean()), 4),
        "cv_macro_f1_std": round(float(cv.std()), 4),
        "realistic_benign_false_positive_rate": round(false_positive_rate, 4),
        "avg_prediction_ms": round(latency_ms, 3),
        "feature_importance": [{"feature": n, "importance": round(v, 4)} for n, v in importance],
    }
    (ARTIFACTS / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"\nSaved model and metrics to {ARTIFACTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
