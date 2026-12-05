# Honeypot-to-Threat-Intel

## Train the attack classifier

From the repository root in PowerShell:

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m app.ml_engine.dataset
..\.venv\Scripts\python.exe -m app.ml_engine.train
```

Training writes the generated dataset to `backend/datasets/training_data.csv`
and the classifier to `backend/models/attack_classifier.pkl`.
The classifier is a pure-Python nearest-centroid model and does not require
scikit-learn's native extensions at runtime.

## Run the API

From the `backend` directory:

```powershell
..\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/docs` to try the API.