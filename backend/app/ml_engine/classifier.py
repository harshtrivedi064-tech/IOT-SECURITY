
# classifier.py

from pathlib import Path
import math
import pickle

from app.ml_engine.feature_extractor import extract_features


BASE_DIR = Path(__file__).resolve().parents[2]
MODEL_PATH = BASE_DIR / "models" / "attack_classifier.pkl"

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

    return {
        "attack_type": attack_type,
        "confidence": round(weights[attack_type] / total_weight, 4)
    }


def load_model():

    global _model

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "ML model not found. Run: "
            "python -m app.ml_engine.train"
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


def classify(e):
    result = predict_attack(e)

    attack_type = result["attack_type"]
    confidence = result["confidence"]

    return attack_type, confidence
