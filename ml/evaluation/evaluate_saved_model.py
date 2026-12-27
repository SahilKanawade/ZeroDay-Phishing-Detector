from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    log_loss,
    roc_auc_score,
)


BASE_DIR = Path(__file__).resolve().parents[1]
DATASET = BASE_DIR / "dataset" / "phishing_dataset.csv"
MODEL = BASE_DIR / "models" / "phishing_model.pkl"
TARGET_COLUMN = "result"
HTML_FEATURES = [
    "favicon",
    "request_url",
    "url_of_anchor",
    "links_in_tags",
    "sfh",
    "submitting_to_email",
    "redirect",
    "on_mouseover",
    "rightclick",
    "popupwindow",
    "iframe",
]


def main():
    print("Loading dataset and saved model artifact...")
    data = pd.read_csv(DATASET)
    artifact = joblib.load(MODEL)

    if isinstance(artifact, dict) and "model" in artifact:
        model = artifact["model"]
        model_features = [str(name) for name in artifact["features"]]
        model_type = artifact.get("model_type", "Bundle")
        threshold = float(artifact.get("optimal_threshold", 0.5))
        cv_metrics = artifact.get("cv_metrics", {})
    else:
        model = artifact
        model_features = (
            [str(name) for name in model.feature_names_in_]
            if hasattr(model, "feature_names_in_")
            else [col for col in data.columns if col != TARGET_COLUMN]
        )
        model_type = type(model).__name__
        threshold = 0.5
        cv_metrics = {}

    conflicting_mask = (
        data.groupby(model_features, dropna=False)[TARGET_COLUMN]
        .transform("nunique")
        > 1
    )
    clean_data = (
        data.loc[~conflicting_mask]
        .drop_duplicates(subset=model_features + [TARGET_COLUMN])
        .reset_index(drop=True)
    )

    X = clean_data[model_features].astype(float)
    y = clean_data[TARGET_COLUMN].astype(int)
    y_actual = (y.to_numpy() == -1).astype(int)

    print("\nMODEL SUMMARY")
    print("Model type:", model_type)
    print("Features:", len(model_features))
    print("Decision threshold:", threshold)
    print("Unique unambiguous rows:", len(clean_data))
    print("Artifact size (MB):", round(MODEL.stat().st_size / (1024 * 1024), 2))

    if cv_metrics:
        print("\nRECORDED OUT-OF-FOLD CV METRICS (from training):")
        for mode, stats in cv_metrics.items():
            print(f"  {mode:<8}: {stats}")

    phish_idx = list(model.classes_).index(-1) if -1 in list(model.classes_) else None

    print("\nIN-SAMPLE SMOKE CHECK (schema/integrity only):")
    for label, mask in (("full", None), ("no_ssl", "no_ssl"), ("url_dns", "url_dns")):
        X_eval = X.copy()
        if mask == "no_ssl" and "sslfinal_state" in X_eval.columns:
            X_eval["sslfinal_state"] = np.nan
        elif mask == "url_dns":
            if "sslfinal_state" in X_eval.columns:
                X_eval["sslfinal_state"] = np.nan
            for col in HTML_FEATURES:
                if col in X_eval.columns:
                    X_eval[col] = np.nan

        if phish_idx is not None and hasattr(model, "predict_proba"):
            probs = model.predict_proba(X_eval)[:, phish_idx]
            active_thr = threshold if label == "full" else 0.5
            preds = np.where(probs >= active_thr, -1, 1)
            auc = round(float(roc_auc_score(y_actual, probs)), 4)
            brier = round(float(brier_score_loss(y_actual, probs)), 4)
            ll = round(float(log_loss(y_actual, np.clip(probs, 1e-6, 1 - 1e-6))), 4)
            acc = round(float(accuracy_score(y, preds)), 4)
            print(f"  [{label:<7}] acc={acc} auc={auc} brier={brier} log_loss={ll}")
        else:
            preds = model.predict(X_eval)
            print(f"  [{label:<7}] acc={round(float(accuracy_score(y, preds)), 4)}")

        if label == "full":
            print(
                classification_report(
                    y,
                    preds,
                    labels=[-1, 1],
                    target_names=["Phishing", "Legitimate"],
                    zero_division=0,
                )
            )
            print("Confusion Matrix (rows=actual, cols=pred; order: -1, 1):")
            print(confusion_matrix(y, preds, labels=[-1, 1]))


if __name__ == "__main__":
    main()
