# classifier.py

from pathlib import Path
import math
import pickle

from app.config import settings
from app.ml_engine.dataset import FEATURE_COLUMNS
from app.ml_engine.feature_extractor import extract_features


BASE_DIR = Path(__file__).resolve().parents[2]
MODEL_PATH = settings.model_path if settings.model_path else (BASE_DIR / "models" / "attack_classifier.pkl")

_model = None


def build_model(rows):
    feature_count = len(rows[0]) - 1
    feature_scales = [
        max(abs(float(row[index])) for row in rows) or 1.0
        for index in range(feature_count)
    ]
    totals = {}
    counts = {}

    for row in rows:
        attack_type = row[-1]
        if attack_type not in totals:
            totals[attack_type] = [0.0] * feature_count
            counts[attack_type] = 0

        for index, value in enumerate(row[:feature_count]):
            totals[attack_type][index] += float(value) / feature_scales[index]
        counts[attack_type] += 1

    centroids = {
        attack_type: [value / counts[attack_type] for value in values]
        for attack_type, values in totals.items()
    }

    return {"feature_scales": feature_scales, "centroids": centroids}


def predict_features(model, features):
    normalized = [
        float(value) / model["feature_scales"][index]
        for index, value in enumerate(features)
    ]
    distances = {
        attack_type: math.sqrt(
            sum((value - centroid[index]) ** 2 for index, value in enumerate(normalized))
        )
        for attack_type, centroid in model["centroids"].items()
    }
    best_distance = min(distances.values())
    weights = {
        attack_type: math.exp(-0.5 * (distance ** 2 - best_distance ** 2))
        for attack_type, distance in distances.items()
    }
    total_weight = sum(weights.values())
    attack_type = min(distances, key=distances.get)
    probabilities = {
        k: round(w / total_weight, 4) for k, w in weights.items()
    }

    return {
        "attack_type": attack_type,
        "confidence": probabilities[attack_type],
        "probabilities": probabilities,
        "distances": {k: round(v, 4) for k, v in distances.items()},
    }


def load_model(force_reload: bool = False):
    global _model

    if _model is not None and not force_reload:
        return _model

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"ML model not found at {MODEL_PATH}. Run: python -m app.ml_engine.train"
        )

    with MODEL_PATH.open("rb") as model_file:
        _model = pickle.load(model_file)

    return _model


def predict_attack(event):
    global _model

    if _model is None:
        load_model()

    features = extract_features(event)
    return predict_features(_model, features[0])


def explain_prediction(event):
    """Return classification result with extracted features and per-class distances."""
    global _model
    if _model is None:
        load_model()

    features = extract_features(event)[0]
    prediction = predict_features(_model, features)
    feature_map = {
        name: features[idx]
        for idx, name in enumerate(FEATURE_COLUMNS)
        if idx < len(features)
    }
    return {
        **prediction,
        "features": feature_map,
    }


def get_model_diagnostics():
    global _model
    if _model is None:
        load_model()

    return {
        "model_type": "Nearest-Centroid Classifier (Pure Python)",
        "model_path": str(MODEL_PATH),
        "feature_columns": FEATURE_COLUMNS,
        "classes": sorted(_model["centroids"].keys()),
        "feature_scales": _model["feature_scales"],
        "centroids": {
            k: [round(v, 4) for v in vals]
            for k, vals in _model["centroids"].items()
        },
    }


def classify(e):
    result = predict_attack(e)
    return result["attack_type"], result["confidence"]
