"""Store a trained scikit-learn Random Forest as plain NumPy arrays, and
predict from those arrays without importing scikit-learn.

Importing scikit-learn takes about 1.7 s on the development laptop, which is
too slow for a check that runs on every request (Report NFR "Performance and
Latency"). The forest itself is unchanged: every tree's split features,
thresholds and leaf class distributions are copied, and prediction averages
the trees' probabilities exactly like RandomForestClassifier.predict_proba.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np


def export_forest(model, feature_names, class_names, path: Path) -> None:
    lefts, rights, feats, thresholds, values, roots = [], [], [], [], [], []
    offset = 0
    for estimator in model.estimators_:
        tree = estimator.tree_
        left = tree.children_left.copy()
        right = tree.children_right.copy()
        leaf = left == -1
        left[~leaf] += offset
        right[~leaf] += offset
        value = tree.value[:, 0, :].astype(np.float64)
        value /= value.sum(axis=1, keepdims=True)  # per-leaf class probabilities
        lefts.append(left)
        rights.append(right)
        feats.append(tree.feature)
        thresholds.append(tree.threshold)
        values.append(value.astype(np.float32))
        roots.append(offset)
        offset += tree.node_count
    np.savez_compressed(
        path,
        left=np.concatenate(lefts).astype(np.int32),
        right=np.concatenate(rights).astype(np.int32),
        feature=np.concatenate(feats).astype(np.int32),
        threshold=np.concatenate(thresholds).astype(np.float64),
        value=np.concatenate(values),
        roots=np.array(roots, dtype=np.int32),
        feature_names=np.array(feature_names),
        class_names=np.array(class_names),
    )


class ExportedForest:
    def __init__(self, path: Path):
        data = np.load(path, allow_pickle=False)
        self.left = data["left"]
        self.right = data["right"]
        self.feature = data["feature"]
        self.threshold = data["threshold"]
        self.value = data["value"]
        self.roots = data["roots"]
        self.feature_names = [str(n) for n in data["feature_names"]]
        self.class_names = [str(n) for n in data["class_names"]]

    def predict_proba(self, vector) -> np.ndarray:
        # Same float32 input scikit-learn uses, compared against its thresholds.
        x = np.asarray(vector, dtype=np.float32).astype(np.float64)
        left, right, feature, threshold = self.left, self.right, self.feature, self.threshold
        total = np.zeros(self.value.shape[1], dtype=np.float64)
        for node in self.roots:
            node = int(node)
            while left[node] != -1:
                node = int(left[node]) if x[feature[node]] <= threshold[node] else int(right[node])
            total += self.value[node]
        return total / len(self.roots)
