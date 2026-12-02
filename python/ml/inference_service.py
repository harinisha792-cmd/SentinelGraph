"""
FastAPI ML Inference & Training Microservice.
Exposes /health, /status, /train, and /predict endpoints.
Never fabricates predictions if no trained joblib model artifact is present.
"""
import json
import os
from datetime import datetime, timezone
from typing import List, Optional
import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from train_cicids import FEATURE_COLUMNS, train_pipeline

app = FastAPI(title="SentinelGraph ML Inference Service", version="1.0.0")
MODELS_DIR = os.environ.get("MODELS_DIR", "../data/models")
METADATA_FILE = os.path.join(MODELS_DIR, "active_python_model.json")


class PredictRequest(BaseModel):
    features: List[float]


class TrainRequest(BaseModel):
    dataset_path: str = "../data/datasets/cicids2017_curated_flows.csv"
    n_estimators: int = 120
    max_depth: int = 12
    use_xgboost: bool = False


def _load_active_bundle():
    if not os.path.exists(METADATA_FILE):
        raise HTTPException(status_code=400, detail="MODEL_NOT_TRAINED: No trained Python ML model artifact found.")
    with open(METADATA_FILE, "r", encoding="utf-8") as f:
        meta = json.load(f)
    artifact_path = meta.get("artifactPath")
    if not artifact_path or not os.path.exists(artifact_path):
        raise HTTPException(status_code=400, detail="MODEL_NOT_TRAINED: Model joblib file missing on disk.")
    bundle = joblib.load(artifact_path)
    return bundle, meta


@app.get("/health")
def health():
    return {"status": "ok", "model_available": os.path.exists(METADATA_FILE)}


@app.get("/status")
def status():
    if not os.path.exists(METADATA_FILE):
        return {"trained": False, "message": "Model not trained."}
    with open(METADATA_FILE, "r", encoding="utf-8") as f:
        return {"trained": True, "model": json.load(f)}


@app.post("/train")
def train(req: TrainRequest):
    try:
        metrics = train_pipeline(
            dataset_path=req.dataset_path,
            output_dir=MODELS_DIR,
            n_estimators=req.n_estimators,
            max_depth=req.max_depth,
            use_xgboost=req.use_xgboost,
        )
        return {"trained": True, "model": metrics}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/predict")
def predict(req: PredictRequest):
    bundle, _meta = _load_active_bundle()
    if len(req.features) != len(FEATURE_COLUMNS):
        raise HTTPException(
            status_code=422,
            detail=f"Expected {len(FEATURE_COLUMNS)} features ({FEATURE_COLUMNS}), received {len(req.features)}.",
        )
    vec = np.array([req.features], dtype=np.float64)
    model = bundle["model"]
    encoder = bundle["encoder"]
    probs = model.predict_proba(vec)[0]
    classes = encoder.classes_.tolist()
    best_idx = int(np.argmax(probs))

    return {
        "predictedClass": classes[best_idx],
        "probabilities": {cls: round(float(probs[i]), 4) for i, cls in enumerate(classes)},
        "modelVersion": bundle["version"],
        "runtime": "Python FastAPI (scikit-learn)",
        "relevantFeatures": {fname: round(float(req.features[i]), 4) for i, fname in enumerate(FEATURE_COLUMNS)},
        "predictionTimestamp": datetime.now(timezone.utc).isoformat(),
    }
