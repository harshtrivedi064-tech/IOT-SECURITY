"""Train, cross-validate, compare and persist the attack classifier."""

from __future__ import annotations

import random
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from app.ml_engine.classifier import MODEL_PATH, build_model, predict_features, save_model
from app.ml_engine.dataset import ATTACK_TYPES, build_dataset

KINDS = ("centroid", "gaussian_nb")


def stratified_split(rows, test_fraction: float = 0.2, seed: int = 7):
    rng = random.Random(seed)
    grouped = defaultdict(list)
    for r in rows:
        grouped[r[-1]].append(r)
    train, test = [], []
    for items in grouped.values():
        rng.shuffle(items)
        cut = max(1, int(len(items) * test_fraction))
        test.extend(items[:cut])
        train.extend(items[cut:])
    return train, test


def evaluate(model, rows) -> dict[str, Any]:
    labels = ATTACK_TYPES
    matrix = {t: {p: 0 for p in labels} for t in labels}
    for r in rows:
        pred = predict_features(model, r[:-1])["attack_type"]
        matrix[str(r[-1])][pred] += 1

    per_class, f1s = {}, []
    for lab in labels:
        tp = matrix[lab][lab]
        fp = sum(matrix[o][lab] for o in labels if o != lab)
        fn = sum(matrix[lab][o] for o in labels if o != lab)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_class[lab] = {"precision": round(precision, 3), "recall": round(recall, 3),
                          "f1": round(f1, 3), "support": tp + fn}
        f1s.append(f1)
    correct = sum(matrix[l][l] for l in labels)
    return {
        "accuracy": round(correct / len(rows), 4),
        "macro_f1": round(sum(f1s) / len(f1s), 4),
        "per_class": per_class,
        "confusion_matrix": matrix,
        "labels": labels,
        "samples": len(rows),
    }


def cross_validate(rows, kind: str, folds: int = 5, seed: int = 11) -> float:
    rng = random.Random(seed)
    grouped = defaultdict(list)
    for r in rows:
        grouped[r[-1]].append(r)
    buckets: list[list] = [[] for _ in range(folds)]
    for items in grouped.values():
        rng.shuffle(items)
        for i, item in enumerate(items):
            buckets[i % folds].append(item)
    scores = []
    for k in range(folds):
        test = buckets[k]
        train = [r for j, b in enumerate(buckets) if j != k for r in b]
        scores.append(evaluate(build_model(train, kind), test)["macro_f1"])
    return round(sum(scores) / folds, 4)


def train_model(verbose: bool = True) -> dict[str, Any]:
    rows = build_dataset()
    train_rows, test_rows = stratified_split(rows)

    comparison = {}
    for kind in KINDS:
        comparison[kind] = {
            "cv_macro_f1": cross_validate(train_rows, kind),
            "test": evaluate(build_model(train_rows, kind), test_rows),
        }
    best_kind = max(KINDS, key=lambda k: comparison[k]["cv_macro_f1"])

    final = build_model(rows, best_kind)  # refit on every row for deployment
    final["trained_at"] = datetime.now(timezone.utc).isoformat()
    final["training_rows"] = len(rows)
    final["metrics"] = {
        "selected": best_kind,
        "selection_rule": "highest 5-fold cross-validated macro-F1",
        "comparison": comparison,
        "held_out_test": comparison[best_kind]["test"],
    }
    save_model(final)

    if verbose:
        print("Model comparison (5-fold CV macro-F1 / held-out accuracy)")
        for kind in KINDS:
            c = comparison[kind]
            print(f"  {kind:<12} cv_f1={c['cv_macro_f1']:.3f}  test_acc={c['test']['accuracy']:.3f}")
        print(f"Selected: {best_kind}\nSaved to: {MODEL_PATH}")
    return final


if __name__ == "__main__":
    train_model()
