"""Pure-Python attack classifiers (nearest-centroid + Gaussian Naive Bayes).

No heavy ML dependency is required, models are persisted as plain JSON (no
pickle, so loading a model file can never execute code), and every prediction is
explainable: per-class probabilities, centroid distances, and an anomaly score
that flags behaviour unlike anything in the training data.
"""

from __future__ import annotations

import json
import math
import threading
from pathlib import Path
from typing import Any, Sequence

from app.config import settings
from app.ml_engine.dataset import FEATURE_COLUMNS
from app.ml_engine.feature_extractor import extract_features

MODEL_PATH: Path = settings.model_path
NOVELTY_THRESHOLD = 1.6  # distance / class radius above which behaviour is "novel"
GNB_TEMPERATURE = 3.0    # softens Naive-Bayes posteriors (raw NB is overconfident)
GNB_VAR_FLOOR = 0.02

_model: dict[str, Any] | None = None
_lock = threading.Lock()


# --------------------------------------------------------------------------- training
def _scales(rows: Sequence[Sequence[Any]]) -> list[float]:
    n = len(rows[0]) - 1
    return [max(abs(float(r[i])) for r in rows) or 1.0 for i in range(n)]


def _normalize(features: Sequence[float], scales: Sequence[float]) -> list[float]:
    return [float(v) / scales[i] for i, v in enumerate(features)]


def _centroid_and_radius(rows, scales):
    by_class: dict[str, list[list[float]]] = {}
    for r in rows:
        by_class.setdefault(str(r[-1]), []).append(_normalize(r[:-1], scales))
    centroids, radii = {}, {}
    for label, vecs in by_class.items():
        dim = len(vecs[0])
        c = [sum(v[i] for v in vecs) / len(vecs) for i in range(dim)]
        dists = sorted(math.dist(v, c) for v in vecs)
        centroids[label] = c
        radii[label] = max(dists[int(0.95 * (len(dists) - 1))], 1e-3)
    return centroids, radii


def build_model(rows, kind: str = "centroid") -> dict[str, Any]:
    """Train a model of ``kind`` ('centroid' or 'gaussian_nb') from labelled rows."""
    scales = _scales(rows)
    centroids, radii = _centroid_and_radius(rows, scales)
    model: dict[str, Any] = {
        "type": kind,
        "feature_scales": scales,
        "centroids": centroids,
        "radii": radii,
        "feature_columns": FEATURE_COLUMNS,
    }
    if kind == "gaussian_nb":
        by_class: dict[str, list[list[float]]] = {}
        for r in rows:
            by_class.setdefault(str(r[-1]), []).append(_normalize(r[:-1], scales))
        total = len(rows)
        stats = {}
        for label, vecs in by_class.items():
            dim = len(vecs[0])
            mean = [sum(v[i] for v in vecs) / len(vecs) for i in range(dim)]
            var = [
                max(sum((v[i] - mean[i]) ** 2 for v in vecs) / len(vecs), GNB_VAR_FLOOR)
                for i in range(dim)
            ]
            stats[label] = {"mean": mean, "var": var, "prior": len(vecs) / total}
        model["gnb"] = stats
    elif kind != "centroid":
        raise ValueError(f"Unknown model kind: {kind}")
    return model


# ------------------------------------------------------------------------- inference
def _softmax(scores: dict[str, float]) -> dict[str, float]:
    top = max(scores.values())
    exps = {k: math.exp(v - top) for k, v in scores.items()}
    total = sum(exps.values())
    return {k: v / total for k, v in exps.items()}


def predict_features(model: dict[str, Any], features: Sequence[float]) -> dict[str, Any]:
    x = _normalize(features, model["feature_scales"])
    distances = {k: math.dist(x, c) for k, c in model["centroids"].items()}
    nearest = min(distances, key=distances.get)

    if model.get("type") == "gaussian_nb":
        log_post = {}
        for label, st in model["gnb"].items():
            ll = math.log(max(st["prior"], 1e-9))
            for xi, mu, var in zip(x, st["mean"], st["var"]):
                ll += -0.5 * (math.log(2 * math.pi * var) + (xi - mu) ** 2 / var) / GNB_TEMPERATURE
            log_post[label] = ll
        probs = _softmax(log_post)
        attack_type = max(probs, key=probs.get)
    else:
        best = distances[nearest]
        probs = _softmax({k: -0.5 * (d ** 2 - best ** 2) for k, d in distances.items()})
        attack_type = nearest

    radius = model.get("radii", {}).get(attack_type, 1.0) or 1.0
    anomaly = distances[attack_type] / radius
    return {
        "attack_type": attack_type,
        "confidence": round(probs[attack_type], 4),
        "probabilities": {k: round(v, 4) for k, v in probs.items()},
        "distances": {k: round(v, 4) for k, v in distances.items()},
        "anomaly_score": round(anomaly, 3),
        "is_novel": anomaly > NOVELTY_THRESHOLD,
        "model_type": model.get("type", "centroid"),
    }


# -------------------------------------------------------------------------- storage
def save_model(model: dict[str, Any], path: Path | None = None) -> Path:
    target = path or MODEL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(model, indent=2), encoding="utf-8")
    return target


def load_model(force_reload: bool = False) -> dict[str, Any]:
    global _model
    with _lock:
        if _model is not None and not force_reload:
            return _model
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"ML model not found at {MODEL_PATH}. Run: python -m app.ml_engine.train"
            )
        _model = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
        return _model


def _ensure() -> dict[str, Any]:
    return _model if _model is not None else load_model()


def predict_attack(event) -> dict[str, Any]:
    return predict_features(_ensure(), extract_features(event)[0])


def explain_prediction(event) -> dict[str, Any]:
    """Classification + the exact feature vector the model saw (explainability)."""
    features = extract_features(event)[0]
    prediction = predict_features(_ensure(), features)
    return {**prediction, "features": dict(zip(FEATURE_COLUMNS, features))}


def get_model_diagnostics() -> dict[str, Any]:
    model = _ensure()
    kind = model.get("type", "centroid")
    return {
        "model_type": {
            "centroid": "Nearest-Centroid Classifier (Pure Python)",
            "gaussian_nb": "Gaussian Naive Bayes (Pure Python)",
        }.get(kind, kind),
        "model_kind": kind,
        "model_path": str(MODEL_PATH),
        "feature_columns": model.get("feature_columns", FEATURE_COLUMNS),
        "classes": sorted(model["centroids"].keys()),
        "feature_scales": model["feature_scales"],
        "centroids": {k: [round(v, 4) for v in vals] for k, vals in model["centroids"].items()},
        "metrics": model.get("metrics", {}),
        "trained_at": model.get("trained_at", ""),
        "training_rows": model.get("training_rows", 0),
    }


def classify(event):
    result = predict_attack(event)
    return result["attack_type"], result["confidence"]
