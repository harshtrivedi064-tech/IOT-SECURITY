
# train.py

from pathlib import Path
import pickle
from collections import defaultdict

from app.ml_engine.classifier import build_model, predict_features
from app.ml_engine.dataset import build_dataset


BASE_DIR = Path(__file__).resolve().parents[2]
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "attack_classifier.pkl"


def train_model():

    print("Preparing training dataset...")

    dataset = build_dataset()
    grouped = defaultdict(list)
    for row in dataset:
        grouped[row[-1]].append(row)

    training_rows = []
    test_rows = []
    for rows in grouped.values():
        training_rows.extend(row for index, row in enumerate(rows) if index % 5)
        test_rows.extend(row for index, row in enumerate(rows) if index % 5 == 0)

    model = build_model(training_rows)
    correct = sum(
        predict_features(model, row[:-1])["attack_type"] == row[-1]
        for row in test_rows
    )
    accuracy = correct / len(test_rows)

    print("\nModel evaluation")
    print("----------------")
    print(f"Test accuracy: {accuracy * 100:.2f}% ({correct}/{len(test_rows)})")

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    with MODEL_PATH.open("wb") as model_file:
        pickle.dump(model, model_file)

    print("\nModel successfully saved!")
    print("Model path:", MODEL_PATH)


if __name__ == "__main__":
    train_model()
