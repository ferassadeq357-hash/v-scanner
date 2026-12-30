# Random Forest payload classifier (Benign / SQLi / XSS)

This is the machine-learning part of V-Scanner. It is connected to the PHP app via
`includes/ml_classifier.php` and used by the **Payload Test-Bed** page (`payload_test.php`).

## Files

| File | Purpose |
|---|---|
| `features.py` | Decodes URL/HTML encoding, then turns a payload into 26 numeric structural features (special-character ratio, SQL keyword count, HTML tag count, quotes, comments, UNION SELECT, stacked queries, event handlers, entropy, ...) |
| `train_rf.py` | Trains a scikit-learn `RandomForestClassifier` (200 trees) and saves `artifacts/rf_model.npz`, `artifacts/rf_model.joblib` and `artifacts/metrics.json` |
| `forest_export.py` | Copies the trained trees into NumPy arrays so `predict.py` does not import scikit-learn (1.7 s) on every request; predictions are identical |
| `predict.py` | Called by PHP: reads one payload on stdin, prints JSON (label, confidence, probabilities, features) |
| `train_model.py`, `predict_nb_baseline.py` | Older Naive Bayes model, kept only as a baseline to compare against |

## Setup and training

```powershell
py -3 -m pip install scikit-learn joblib
py -3 ml/train_rf.py
```

The dataset CSVs are not in this repository because of their size; put them in the project root before training.

Data: `SQLInjection_XSS_CommandInjection_MixDataset.1.0.0.csv` (it already contains every row of the
other CSV), 15,000 unique rows per class, plus 6,000 generated realistic benign inputs (names, emails,
URLs, searches) and 3,000 generated SQLi templates (UNION SELECT, stacked queries) that the dataset lacks.
Classes: 0 = Benign, 1 = SQLi, 2 = XSS. CommandInjection rows are excluded (out of scope).

Results (80/20 split, seed 42; full numbers in `artifacts/metrics.json`):

| Metric | Value |
|---|---|
| Test accuracy (all test rows) | 99.31% |
| Test accuracy (original dataset rows only) | 99.24% |
| 5-fold cross-validation macro F1 | 99.50% |
| False positives on unseen realistic benign inputs | 0.18% |
| Time per check from PHP (Python start + predict) | ~0.4 s |

## How PHP uses it

1. `payload_test.php` receives the input and calls `ml_guard()`.
2. `ml_classify()` starts `python ml/predict.py` with `proc_open` (no shell, so the payload cannot inject commands) and sends the payload on stdin.
3. If the label is SQLi or XSS **and** confidence >= 70% (`ML_CONFIDENCE_THRESHOLD` in `config/ml.php`), the request is blocked with **403**. Otherwise it is allowed (200).
4. Every request is logged in `threat_log`, and its features in `payload_features` (`database/004_ml_threat_log.sql`).
5. If Python fails or times out, the request is blocked (fail-secure).

Admins see all records under **ML Threat Log** (`admin/threat_log.php`).

## Known limits
- Each check starts a new Python process (~0.4 s). A long-running local Python service would bring this to a few milliseconds.
- The dataset's Normal class is movie reviews, and many XSS samples are URLs, so a plain URL such as `https://uthm.edu.my/news?id=5` can be labelled XSS.
- The generated samples come from a template generator, so the false-positive figure above is optimistic; test with real form data too.
