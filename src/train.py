"""
Train intrusion-detection models on NSL-KDD.

Two models are trained:
  * full    - all 41 features, best accuracy for offline analysis of KDD-format records
  * traffic - only header/traffic features, used by the live packet sniffer

For each, Random Forest and XGBoost are compared and the best (by macro-F1 on the
official KDDTest+ set, which contains attack types never seen in training) is saved.

Usage:
    python -m src.train
"""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    ConfusionMatrixDisplay, accuracy_score, classification_report, f1_score,
    precision_score, recall_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from src.dataset import CLASSES, COLUMNS, TRAFFIC_FEATURES, load, make_preprocessor

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
FULL_FEATURES = [c for c in COLUMNS if c not in ("label", "difficulty")]


def candidates():
    return {
        "random_forest": RandomForestClassifier(
            n_estimators=200, class_weight="balanced_subsample", n_jobs=-1, random_state=42),
        "xgboost": XGBClassifier(
            n_estimators=300, max_depth=8, learning_rate=0.1, subsample=0.9,
            colsample_bytree=0.8, tree_method="hist", n_jobs=-1, random_state=42),
    }


def train_variant(name: str, features: list[str], train, test) -> dict:
    enc = LabelEncoder().fit(CLASSES)
    y_train, y_test = enc.transform(train["attack_category"]), enc.transform(test["attack_category"])
    X_train, X_test = train[features], test[features]

    # Up-weight rare classes (R2L, U2R) so the model doesn't ignore them
    counts = np.bincount(y_train, minlength=len(CLASSES))
    weights = (len(y_train) / (len(CLASSES) * np.maximum(counts, 1)))[y_train]
    weights = np.sqrt(weights)

    results, fitted = {}, {}
    for algo, clf in candidates().items():
        pipe = Pipeline([("prep", make_preprocessor(features)), ("clf", clf)])
        print(f"[{name}] training {algo} ...")
        pipe.fit(X_train, y_train, clf__sample_weight=weights)
        pred = pipe.predict(X_test)
        binary_true, binary_pred = (y_test != enc.transform(["normal"])[0]), (pred != enc.transform(["normal"])[0])
        results[algo] = {
            "accuracy_5class": round(accuracy_score(y_test, pred), 4),
            "macro_f1_5class": round(f1_score(y_test, pred, average="macro"), 4),
            "attack_detection_accuracy": round(accuracy_score(binary_true, binary_pred), 4),
            "attack_precision": round(precision_score(binary_true, binary_pred), 4),
            "attack_recall": round(recall_score(binary_true, binary_pred), 4),
        }
        fitted[algo] = (pipe, pred)
        print(json.dumps(results[algo], indent=2))

    best = max(results, key=lambda k: results[k]["macro_f1_5class"])
    pipe, pred = fitted[best]
    report = classification_report(y_test, pred, target_names=enc.classes_, zero_division=0)
    print(f"[{name}] best = {best}\n{report}")

    MODELS_DIR.mkdir(exist_ok=True)
    joblib.dump({"pipeline": pipe, "label_encoder": enc, "features": features, "algorithm": best},
                MODELS_DIR / f"nids_{name}.joblib", compress=3)

    fig, ax = plt.subplots(figsize=(6, 5))
    ConfusionMatrixDisplay.from_predictions(
        enc.inverse_transform(y_test), enc.inverse_transform(pred), labels=CLASSES,
        normalize="true", values_format=".2f", cmap="Blues", ax=ax, colorbar=False)
    ax.set_title(f"{name} model ({best}) — KDDTest+ (row-normalised)")
    fig.tight_layout()
    fig.savefig(MODELS_DIR / f"confusion_matrix_{name}.png", dpi=120)
    plt.close(fig)

    if best == "random_forest" or hasattr(pipe.named_steps["clf"], "feature_importances_"):
        names = pipe.named_steps["prep"].get_feature_names_out()
        imp = pipe.named_steps["clf"].feature_importances_
        top = np.argsort(imp)[-15:]
        fig, ax = plt.subplots(figsize=(7, 5))
        ax.barh([names[i].split("__")[-1] for i in top], imp[top], color="#3b82f6")
        ax.set_title(f"Top 15 features — {name} model")
        fig.tight_layout()
        fig.savefig(MODELS_DIR / f"feature_importance_{name}.png", dpi=120)
        plt.close(fig)

    return {"best_algorithm": best, "results": results, "report": report}


def main() -> None:
    train, test = load("train"), load("test")
    print(f"Train rows: {len(train)}  Test rows: {len(test)}")
    summary = {
        "full": train_variant("full", FULL_FEATURES, train, test),
        "traffic": train_variant("traffic", TRAFFIC_FEATURES, train, test),
    }
    (MODELS_DIR / "metrics.json").write_text(json.dumps(summary, indent=2))
    print(f"Saved models and plots to {MODELS_DIR}/")


if __name__ == "__main__":
    main()
