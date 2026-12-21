
import math
from numbers import Real
from pathlib import Path

import joblib
import pandas as pd


# ============================================================
# LOCATE AND LOAD TRAINED MODEL
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[3]
MODEL_PATH = BASE_DIR / "ml" / "models" / "phishing_model.pkl"

model = joblib.load(MODEL_PATH)


# ============================================================
# MODEL FEATURE SCHEMA — DO NOT CHANGE WITHOUT RETRAINING
# ============================================================

MODEL_FEATURES = [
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


# These features are not currently measured by the analysis pipeline.
# Zero is retained for compatibility with the existing trained model.
KNOWN_UNAVAILABLE_FEATURES = [
    "domain_registration_length",
    "age_of_domain",
    "web_traffic",
    "page_rank",
    "google_index",
    "links_pointing_to_page",
    "statistical_report",
]


# ============================================================
# FEATURE VALIDATION
# ============================================================

def _valid_numeric_value(value):
    if isinstance(value, bool):
        return False

    if not isinstance(value, Real):
        return False

    try:
        return math.isfinite(float(value))
    except (OverflowError, TypeError, ValueError):
        return False


def _build_model_input(features):
    if not isinstance(features, dict):
        raise TypeError("features must be a dictionary")

    row = {}
    missing_features = []
    invalid_features = []

    for feature in MODEL_FEATURES:
        if feature not in features:
            row[feature] = 0
            missing_features.append(feature)
            continue

        value = features[feature]

        if not _valid_numeric_value(value):
            row[feature] = 0
            invalid_features.append(feature)
            continue

        row[feature] = value

    input_data = pd.DataFrame(
        [[row[feature] for feature in MODEL_FEATURES]],
        columns=MODEL_FEATURES,
    )

    return input_data, missing_features, invalid_features


# ============================================================
# PROBABILITY VALIDATION
# ============================================================

def _valid_probability(value):
    if not _valid_numeric_value(value):
        return False

    try:
        numeric_value = float(value)
    except (OverflowError, TypeError, ValueError):
        return False

    return 0.0 <= numeric_value <= 1.0


# ============================================================
# PREDICT PHISHING
# ============================================================

def predict_phishing(features):
    input_data, missing_features, invalid_features = (
        _build_model_input(features)
    )

    prediction = int(model.predict(input_data)[0])

    confidence = None
    phishing_probability = None
    legitimate_probability = None

    # --------------------------------------------------------
    # EXTRACT CLASS PROBABILITIES
    # --------------------------------------------------------

    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(input_data)[0]

        valid_probabilities = [
            float(probability)
            if _valid_probability(probability)
            else None
            for probability in probabilities
        ]

        if hasattr(model, "classes_"):
            class_probabilities = {
                int(class_label): probability
                for class_label, probability in zip(
                    model.classes_,
                    valid_probabilities,
                )
            }

            phishing_probability = class_probabilities.get(-1)
            legitimate_probability = class_probabilities.get(1)

            available_probabilities = [
                probability
                for probability in (
                    phishing_probability,
                    legitimate_probability,
                )
                if probability is not None
            ]

            if available_probabilities:
                confidence = max(available_probabilities)

        else:
            # Preserve compatibility with models that expose
            # predict_proba() but do not expose classes_.
            available_probabilities = [
                probability
                for probability in valid_probabilities
                if probability is not None
            ]

            if available_probabilities:
                confidence = max(available_probabilities)

    # --------------------------------------------------------
    # MAP PREDICTION LABEL
    # --------------------------------------------------------

    if prediction == -1:
        label = "phishing"
    elif prediction == 1:
        label = "legitimate"
    else:
        label = "unknown"

    # --------------------------------------------------------
    # INPUT QUALITY
    # --------------------------------------------------------

    input_complete = not missing_features and not invalid_features

    # --------------------------------------------------------
    # RETURN RESULT
    # --------------------------------------------------------

    return {
        "prediction": prediction,
        "label": label,
        "confidence": confidence,
        "phishing_probability": phishing_probability,
        "legitimate_probability": legitimate_probability,
        "input_complete": input_complete,
        "missing_features": missing_features,
        "invalid_features": invalid_features,
        "known_unavailable_features": KNOWN_UNAVAILABLE_FEATURES.copy(),
    }
