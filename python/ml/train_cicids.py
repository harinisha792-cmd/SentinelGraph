"""
ML Training Pipeline for CICIDS2017 / Labeled Cybersecurity Flow Datasets.
Uses Scikit-learn RandomForestClassifier (and optional XGBoost), stratified split,
class-imbalance weighting, and full evaluation metrics saved alongside the model artifact.
"""
import argparse
import json
import os
from datetime import datetime, timezone
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

FEATURE_COLUMNS = [
    "destination_port",
    "protocol_code",
    "failed_login_count",
    "connection_duration",
    "packet_count",
    "byte_count",
    "packets_per_sec",
    "bytes_per_packet",
    "syn_flag_count",
    "ack_flag_count",
]


def train_pipeline(
    dataset_path: str,
    output_dir: str = "../data/models",
    n_estimators: int = 120,
    max_depth: int = 12,
    test_size: float = 0.25,
    use_xgboost: bool = False,
    seed: int = 42,
) -> dict:
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    df = pd.read_csv(dataset_path)
    df.columns = [c.strip().lower() for c in df.columns]

    label_col = next((c for c in ["label", "attack_cat", "class", "category"] if c in df.columns), None)
    if not label_col:
        raise ValueError("CSV must contain a 'label' column.")

    for col in FEATURE_COLUMNS:
        if col not in df.columns:
            df[col] = 0.0
    df[FEATURE_COLUMNS] = df[FEATURE_COLUMNS].replace([np.inf, -np.inf], np.nan).fillna(0.0)

    X = df[FEATURE_COLUMNS].to_numpy(dtype=np.float64)
    encoder = LabelEncoder()
    y = encoder.fit_transform(df[label_col].astype(str))
    classes = encoder.classes_.tolist()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=seed, stratify=y
    )

    if use_xgboost:
        from xgboost import XGBClassifier
        model = XGBClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=0.1,
            eval_metric="mlogloss",
            random_state=seed,
        )
        algorithm = "XGBClassifier"
    else:
        model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
        )
        algorithm = "RandomForestClassifier (scikit-learn, class_weight='balanced')"

    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)

    cm = confusion_matrix(y_test, y_pred).tolist()
    report_dict = classification_report(y_test, y_pred, target_names=classes, output_dict=True, zero_division=0)

    try:
        roc_auc = float(roc_auc_score(y_test, y_prob, multi_class="ovr", average="macro"))
    except ValueError:
        roc_auc = 0.0

    # False positive rate relative to BENIGN class if present
    benign_idx = next((i for i, c in enumerate(classes) if c.upper() in ("BENIGN", "NORMAL")), None)
    if benign_idx is not None:
        benign_total = sum(cm[benign_idx])
        benign_fp = benign_total - cm[benign_idx][benign_idx]
        fpr = float(benign_fp / benign_total) if benign_total > 0 else 0.0
    else:
        fpr = 0.0

    trained_at = datetime.now(timezone.utc).isoformat()
    version = f"py-rf-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    os.makedirs(output_dir, exist_ok=True)
    artifact_path = os.path.join(output_dir, f"{version}.joblib")
    metadata_path = os.path.join(output_dir, "active_python_model.json")

    joblib.dump({"model": model, "encoder": encoder, "features": FEATURE_COLUMNS, "version": version}, artifact_path)

    metrics = {
        "modelVersion": version,
        "algorithm": algorithm,
        "runtime": "Python scikit-learn / FastAPI",
        "datasetName": os.path.basename(dataset_path),
        "datasetRows": int(len(df)),
        "trainRows": int(len(X_train)),
        "testRows": int(len(X_test)),
        "classes": classes,
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precisionMacro": round(float(precision_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "recallMacro": round(float(recall_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "f1Macro": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "rocAucOvr": round(roc_auc, 4),
        "falsePositiveRate": round(fpr, 4),
        "confusionMatrix": cm,
        "classificationReport": report_dict,
        "artifactPath": artifact_path,
        "trainedAt": trained_at,
    }

    with open(metadata_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    return metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train CICIDS2017 Threat Detection Model")
    parser.add_argument("--dataset", default="../data/datasets/cicids2017_curated_flows.csv")
    parser.add_argument("--n-estimators", type=int, default=120)
    parser.add_argument("--max-depth", type=int, default=12)
    parser.add_argument("--xgboost", action="store_true")
    args = parser.parse_args()
    result = train_pipeline(
        dataset_path=args.dataset,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        use_xgboost=args.xgboost,
    )
    print(json.dumps(result, indent=2))
