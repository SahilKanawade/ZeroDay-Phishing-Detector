from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, VotingClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold


BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_PATH = BASE_DIR / "dataset" / "phishing_dataset.csv"
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "phishing_model.pkl"

TARGET_COLUMN = "result"
N_SPLITS = 5
RANDOM_STATE = 42

UNAVAILABLE_FEATURES = [
    "domain_registration_length",
    "age_of_domain",
    "web_traffic",
    "page_rank",
    "google_index",
    "links_pointing_to_page",
    "statistical_report",
]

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

PARTIAL_HTML_FEATURES = [
    "favicon",
    "request_url",
    "url_of_anchor",
    "links_in_tags",
]


def build_augmented_training_set(X_train: pd.DataFrame, y_train: pd.Series, seed: int):
    """
    Augment training rows with realistic inference-time missingness using NaN.

    Copies represent:
    1. Full measurable features (HTML + TLS + URL + DNS).
    2. HTML available, TLS unverified/unmeasured (sslfinal_state = NaN).
    3. Page unreachable / URL + DNS only (sslfinal_state and HTML = NaN).
    4. Partial HTML measurements (pages without anchors/favicons/images).
    """
    rng = np.random.default_rng(seed)

    X_no_ssl = X_train.copy()
    X_no_ssl["sslfinal_state"] = np.nan

    X_url_dns = X_train.copy()
    X_url_dns["sslfinal_state"] = np.nan
    X_url_dns[HTML_FEATURES] = np.nan

    X_partial = X_train.copy()
    for col in PARTIAL_HTML_FEATURES:
        mask = rng.random(len(X_partial)) < 0.35
        X_partial.loc[mask, col] = np.nan

    X_aug = pd.concat(
        [X_train, X_no_ssl, X_url_dns, X_partial],
        ignore_index=True,
    )
    y_aug = pd.concat([y_train, y_train, y_train, y_train], ignore_index=True)
    return X_aug, y_aug


def make_model() -> VotingClassifier:
    """Build a diverse, native-NaN-aware soft-voting HistGradientBoosting ensemble."""
    return VotingClassifier(
        estimators=[
            (
                "hgb_balanced",
                HistGradientBoostingClassifier(
                    max_iter=250,
                    learning_rate=0.06,
                    max_leaf_nodes=31,
                    min_samples_leaf=15,
                    l2_regularization=1.0,
                    random_state=RANDOM_STATE,
                ),
            ),
            (
                "hgb_deep",
                HistGradientBoostingClassifier(
                    max_iter=300,
                    learning_rate=0.04,
                    max_leaf_nodes=63,
                    min_samples_leaf=12,
                    l2_regularization=2.0,
                    random_state=RANDOM_STATE + 1,
                ),
            ),
            (
                "hgb_regularized",
                HistGradientBoostingClassifier(
                    max_iter=280,
                    learning_rate=0.05,
                    max_leaf_nodes=23,
                    min_samples_leaf=20,
                    l2_regularization=2.5,
                    random_state=RANDOM_STATE + 2,
                ),
            ),
        ],
        voting="soft",
        weights=[3, 2, 1],
    )


def load_clean_dataset():
    data = pd.read_csv(DATASET_PATH)
    all_features = [col for col in data.columns if col != TARGET_COLUMN]
    measurable_features = [
        col for col in all_features if col not in UNAVAILABLE_FEATURES
    ]

    conflicting_mask = (
        data.groupby(measurable_features, dropna=False)[TARGET_COLUMN]
        .transform("nunique")
        > 1
    )
    clean_data = (
        data.loc[~conflicting_mask]
        .drop_duplicates(subset=measurable_features + [TARGET_COLUMN])
        .reset_index(drop=True)
    )

    print(f"Original rows: {len(data)}")
    print(f"Measurable features: {len(measurable_features)} (dropped {len(UNAVAILABLE_FEATURES)} unavailable)")
    print(f"Contradictory rows removed: {int(conflicting_mask.sum())}")
    print(f"Unique unambiguous rows retained: {len(clean_data)}")
    print("Label distribution:", clean_data[TARGET_COLUMN].value_counts().sort_index().to_dict())

    X = clean_data[measurable_features].astype(float)
    y = clean_data[TARGET_COLUMN].astype(int)
    return X, y, measurable_features


def tune_threshold(y_actual: np.ndarray, phishing_probs: np.ndarray) -> float:
    best_threshold = 0.50
    best_f1 = -1.0
    for threshold in np.linspace(0.35, 0.65, 61):
        preds = (phishing_probs >= threshold).astype(int)
        score = f1_score(y_actual, preds, zero_division=0)
        if score > best_f1:
            best_f1 = score
            best_threshold = float(threshold)
    return round(best_threshold, 3)


def evaluate_cv(X: pd.DataFrame, y: pd.Series, measurable_features: list[str]):
    splitter = StratifiedKFold(
        n_splits=N_SPLITS,
        shuffle=True,
        random_state=RANDOM_STATE,
    )
    modes = ("full", "no_ssl", "url_dns")
    probs = {mode: np.empty(len(X), dtype=float) for mode in modes}
    perm_importances = np.zeros(len(measurable_features), dtype=float)

    for fold, (train_idx, test_idx) in enumerate(splitter.split(X, y), start=1):
        X_tr, y_tr = build_augmented_training_set(
            X.iloc[train_idx],
            y.iloc[train_idx],
            seed=RANDOM_STATE + fold,
        )
        clf = make_model()
        clf.fit(X_tr, y_tr)
        phish_idx = list(clf.classes_).index(-1)

        X_te = X.iloc[test_idx]
        y_te = y.iloc[test_idx]

        # Accumulate out-of-fold permutation importance on intact measurable features.
        perm = permutation_importance(
            clf,
            X_te,
            y_te,
            n_repeats=5,
            random_state=RANDOM_STATE + fold,
            scoring="accuracy",
            n_jobs=1,
        )
        perm_importances += np.maximum(perm.importances_mean, 0.0)

        for mode in modes:
            X_eval = X_te.copy()
            if mode == "no_ssl":
                X_eval["sslfinal_state"] = np.nan
            elif mode == "url_dns":
                X_eval["sslfinal_state"] = np.nan
                X_eval[HTML_FEATURES] = np.nan
            probs[mode][test_idx] = clf.predict_proba(X_eval)[:, phish_idx]

    perm_importances /= N_SPLITS
    total_imp = perm_importances.sum()
    if total_imp > 0:
        perm_importances = perm_importances / total_imp

    y_actual = (y.to_numpy() == -1).astype(int)
    optimal_threshold = tune_threshold(y_actual, probs["full"])

    cv_metrics = {}
    print("\n5-FOLD DEDUPLICATED OUT-OF-FOLD CV RESULTS")
    for mode in modes:
        p = probs[mode]
        threshold = optimal_threshold if mode == "full" else 0.50
        y_pred = (p >= threshold).astype(int)
        y_cls = np.where(y_pred == 1, -1, 1)
        metrics = {
            "accuracy": round(float(accuracy_score(y, y_cls)), 4),
            "balanced_accuracy": round(float(balanced_accuracy_score(y, y_cls)), 4),
            "precision": round(float(precision_score(y_actual, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_actual, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_actual, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_actual, p)), 4),
            "brier": round(float(brier_score_loss(y_actual, p)), 4),
            "log_loss": round(float(log_loss(y_actual, np.clip(p, 1e-6, 1 - 1e-6))), 4),
            "pred_phish_rate": round(float(y_pred.mean()), 4),
            "threshold": threshold,
        }
        cv_metrics[mode] = metrics
        print(
            f"  {mode:<8} | acc={metrics['accuracy']:.4f} "
            f"prec={metrics['precision']:.4f} rec={metrics['recall']:.4f} "
            f"f1={metrics['f1']:.4f} auc={metrics['roc_auc']:.4f} "
            f"brier={metrics['brier']:.4f} ll={metrics['log_loss']:.4f} "
            f"thr={threshold:.3f} phish_rate={metrics['pred_phish_rate']:.3f}"
        )

    y_full_cls = np.where(probs["full"] >= optimal_threshold, -1, 1)
    print(f"\nOptimal OOF phishing probability threshold: {optimal_threshold:.3f}")
    print("\nFull-feature Classification Report (out-of-fold):")
    print(
        classification_report(
            y,
            y_full_cls,
            labels=[-1, 1],
            target_names=["Phishing", "Legitimate"],
            zero_division=0,
        )
    )
    print("Confusion Matrix (rows=actual, cols=pred; order: -1, 1):")
    print(confusion_matrix(y, y_full_cls, labels=[-1, 1]))

    return cv_metrics, perm_importances.tolist(), optimal_threshold


def main():
    X, y, measurable_features = load_clean_dataset()
    cv_metrics, perm_importances, optimal_threshold = evaluate_cv(
        X, y, measurable_features
    )

    print("\nTraining final production HGB ensemble on all clean rows...")
    X_aug, y_aug = build_augmented_training_set(X, y, seed=RANDOM_STATE)
    model = make_model()
    model.fit(X_aug, y_aug)

    importance_df = pd.DataFrame({
        "feature": measurable_features,
        "importance": perm_importances,
    }).sort_values(by="importance", ascending=False)
    print("\nTop 10 Out-of-Fold Permutation Importances:")
    print(importance_df.head(10).to_string(index=False))

    bundle = {
        "schema_version": 2,
        "model_type": "HistGradientBoosting Ensemble (3-model soft voting)",
        "model": model,
        "features": measurable_features,
        "feature_importances": perm_importances,
        "importance_method": "out_of_fold_permutation_accuracy",
        "optimal_threshold": optimal_threshold,
        "cv_metrics": cv_metrics,
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, MODEL_PATH, compress=3)
    size_mb = MODEL_PATH.stat().st_size / (1024 * 1024)
    print(f"\nSaved HGB ensemble bundle to {MODEL_PATH} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
