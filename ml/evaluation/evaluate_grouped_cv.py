
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


# ============================================================
# PATHS AND FEATURE SCHEMA
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[1]
DATASET_PATH = BASE_DIR / "dataset" / "phishing_dataset.csv"

EXPECTED_FEATURES = [
    "having_ip_address",
    "url_length",
    "shortining_service",
    "having_at_symbol",
    "double_slash_redirecting",
    "prefix_suffix",
    "having_sub_domain",
    "sslfinal_state",
    "domain_registration_length",
    "favicon",
    "port",
    "https_token",
    "request_url",
    "url_of_anchor",
    "links_in_tags",
    "sfh",
    "submitting_to_email",
    "abnormal_url",
    "redirect",
    "on_mouseover",
    "rightclick",
    "popupwindow",
    "iframe",
    "age_of_domain",
    "dnsrecord",
    "web_traffic",
    "page_rank",
    "google_index",
    "links_pointing_to_page",
    "statistical_report",
]

TARGET_COLUMN = "result"
N_SPLITS = 5
RANDOM_STATE = 42


# ============================================================
# LOAD AND VALIDATE DATASET
# ============================================================

def load_dataset():
    print("Loading dataset...")

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}"
        )

    data = pd.read_csv(DATASET_PATH)

    if TARGET_COLUMN not in data.columns:
        raise ValueError("Dataset is missing the result column.")

    dataset_features = [
        column
        for column in data.columns
        if column != TARGET_COLUMN
    ]

    if dataset_features != EXPECTED_FEATURES:
        raise ValueError(
            "Dataset feature names or order do not match "
            "the production predictor schema."
        )

    if len(EXPECTED_FEATURES) != 30:
        raise ValueError("Unexpected feature schema length.")

    if data.empty:
        raise ValueError("Dataset is empty.")

    if data[TARGET_COLUMN].isna().any():
        raise ValueError("Target column contains missing values.")

    if not set(data[TARGET_COLUMN].unique()).issubset({-1, 1}):
        raise ValueError("Unexpected target labels.")

    X = data[EXPECTED_FEATURES].copy()
    y = data[TARGET_COLUMN].astype(int).copy()

    if not all(
        pd.api.types.is_numeric_dtype(X[column])
        for column in EXPECTED_FEATURES
    ):
        raise ValueError("One or more features are not numeric.")

    if not np.isfinite(X.to_numpy(dtype=float)).all():
        raise ValueError("Feature data contains NaN or infinity.")

    return data, X, y


# ============================================================
# REMOVE AMBIGUOUS FEATURE COMBINATIONS
# ============================================================

def prepare_unambiguous_data(data, X, y):
    print("\nDATASET QUALITY AUDIT")

    original_rows = len(data)

    # Identify feature combinations associated with both labels.
    label_counts = data.groupby(
        EXPECTED_FEATURES,
        dropna=False,
    )[TARGET_COLUMN].nunique()

    conflicting_groups = label_counts[label_counts > 1]

    conflicting_group_count = len(conflicting_groups)

    conflicting_mask = (
        data.groupby(
            EXPECTED_FEATURES,
            dropna=False,
        )[TARGET_COLUMN].transform("nunique") > 1
    )

    conflicting_row_count = int(conflicting_mask.sum())

    # Remove all rows belonging to contradictory feature groups.
    clean_data = data.loc[~conflicting_mask].copy()

    # Collapse repeated identical feature-label records.
    before_deduplication = len(clean_data)

    clean_data = clean_data.drop_duplicates(
        subset=EXPECTED_FEATURES + [TARGET_COLUMN]
    ).reset_index(drop=True)

    duplicates_removed = (
        before_deduplication - len(clean_data)
    )

    clean_X = clean_data[EXPECTED_FEATURES].copy()
    clean_y = clean_data[TARGET_COLUMN].astype(int).copy()

    # Each remaining feature combination should be unique.
    unique_feature_groups = clean_X.drop_duplicates().shape[0]

    if unique_feature_groups != len(clean_X):
        raise RuntimeError(
            "Duplicate feature combinations remain after cleaning."
        )

    class_counts = clean_y.value_counts()

    print("Original rows:", original_rows)
    print("Contradictory feature groups:", conflicting_group_count)
    print("Rows in contradictory groups:", conflicting_row_count)
    print("Identical records removed:", duplicates_removed)
    print("Rows retained:", len(clean_data))
    print("Unique feature combinations retained:", unique_feature_groups)
    print("Retained label counts:")
    print(class_counts.sort_index().to_string())

    if len(clean_data) < N_SPLITS:
        raise ValueError(
            "Not enough rows for stratified cross-validation."
        )

    if clean_y.nunique() != 2:
        raise ValueError(
            "Both target classes must remain after cleaning."
        )

    if class_counts.min() < N_SPLITS:
        raise ValueError(
            "Each target class must contain at least "
            f"{N_SPLITS} records for stratified cross-validation."
        )

    return clean_X, clean_y


# ============================================================
# STRATIFIED CROSS-VALIDATION
# ============================================================

def evaluate_stratified_cv(X, y):
    print("\nSTRATIFIED CROSS-VALIDATION")
    print("Folds:", N_SPLITS)
    print("Features:", len(EXPECTED_FEATURES))
    print("Temporary model: RandomForestClassifier")
    print("Trees: 200")
    print("Random state:", RANDOM_STATE)
    print("Strategy: StratifiedKFold")
    print("Shuffle: True")

    splitter = StratifiedKFold(
        n_splits=N_SPLITS,
        shuffle=True,
        random_state=RANDOM_STATE,
    )

    predictions = np.empty(len(X), dtype=int)
    phishing_probabilities = np.empty(len(X), dtype=float)

    for fold_number, (train_indices, test_indices) in enumerate(
        splitter.split(X, y),
        start=1,
    ):
        X_train = X.iloc[train_indices]
        X_test = X.iloc[test_indices]

        y_train = y.iloc[train_indices]
        y_test = y.iloc[test_indices]

        model = RandomForestClassifier(
            n_estimators=200,
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )

        model.fit(X_train, y_train)

        fold_predictions = model.predict(X_test)

        probabilities = model.predict_proba(X_test)

        class_mapping = {
            int(class_label): index
            for index, class_label in enumerate(model.classes_)
        }

        if -1 not in class_mapping or 1 not in class_mapping:
            raise RuntimeError(
                f"Fold {fold_number} does not contain both "
                "training classes."
            )

        phishing_index = class_mapping[-1]

        predictions[test_indices] = fold_predictions

        phishing_probabilities[test_indices] = (
            probabilities[:, phishing_index]
        )

        print(
            f"Fold {fold_number}/{N_SPLITS}: "
            f"train={len(train_indices)}, "
            f"test={len(test_indices)}, "
            f"train_phishing={(y_train == -1).sum()}, "
            f"test_phishing={(y_test == -1).sum()}"
        )

    if not np.isfinite(phishing_probabilities).all():
        raise RuntimeError(
            "Evaluation produced invalid phishing probabilities."
        )

    return predictions, phishing_probabilities


# ============================================================
# REPORT METRICS
# ============================================================

def report_metrics(y, predictions, phishing_probabilities):
    actual_phishing = (y.to_numpy() == -1).astype(int)

    predicted_phishing = (predictions == -1).astype(int)

    print("\nOUT-OF-FOLD EVALUATION RESULTS")

    print(
        "Accuracy:",
        round(accuracy_score(y, predictions), 4),
    )

    print(
        "Balanced accuracy:",
        round(balanced_accuracy_score(y, predictions), 4),
    )

    print(
        "Phishing precision:",
        round(
            precision_score(
                actual_phishing,
                predicted_phishing,
                zero_division=0,
            ),
            4,
        ),
    )

    print(
        "Phishing recall:",
        round(
            recall_score(
                actual_phishing,
                predicted_phishing,
                zero_division=0,
            ),
            4,
        ),
    )

    print(
        "Phishing F1:",
        round(
            f1_score(
                actual_phishing,
                predicted_phishing,
                zero_division=0,
            ),
            4,
        ),
    )

    print(
        "Phishing ROC-AUC:",
        round(
            roc_auc_score(
                actual_phishing,
                phishing_probabilities,
            ),
            4,
        ),
    )

    print("\nClassification Report:")

    print(
        classification_report(
            y,
            predictions,
            labels=[-1, 1],
            target_names=["Phishing", "Legitimate"],
            zero_division=0,
        )
    )

    print("Confusion Matrix")
    print("Rows = actual, columns = predicted")
    print("Order: Phishing (-1), Legitimate (+1)")

    print(
        confusion_matrix(
            y,
            predictions,
            labels=[-1, 1],
        )
    )


# ============================================================
# MAIN
# ============================================================

def main():
    data, X, y = load_dataset()

    clean_X, clean_y = prepare_unambiguous_data(
        data,
        X,
        y,
    )

    predictions, phishing_probabilities = evaluate_stratified_cv(
        clean_X,
        clean_y,
    )

    report_metrics(
        clean_y,
        predictions,
        phishing_probabilities,
    )

    print("\nEvaluation complete.")
    print("Production model was not loaded or modified.")
    print("No model artifact was saved.")
    print("Results measure held-out feature combinations,")
    print("not necessarily unseen domains.")
    print("These results are not a guarantee of production performance.")


if __name__ == "__main__":
    main()
