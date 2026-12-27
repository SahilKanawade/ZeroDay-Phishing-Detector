import math
from numbers import Real
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix, hstack

from backend.app.services.url_ml_features import (
    URL_NUMERIC_FEATURES,
    extract_url_representation,
)


# ============================================================
# LOCATE AND LOAD TRAINED MODEL OR BUNDLE
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[3]
MODEL_PATH = BASE_DIR / "ml" / "models" / "phishing_model.pkl"

_raw_artifact = joblib.load(MODEL_PATH)

if isinstance(_raw_artifact, dict) and _raw_artifact.get("schema_version") == 3:
    MODEL_BUNDLE = _raw_artifact
    SCHEMA_VERSION = 3
    model = _raw_artifact["lr_model"]
    MODEL_TYPE = str(_raw_artifact.get("model_type", "Worldwide Hybrid Model"))
    OPTIMAL_THRESHOLD = float(_raw_artifact.get("optimal_threshold", 0.5))
    GLOBAL_FEATURE_IMPORTANCES = dict(
        zip(
            [str(name) for name in _raw_artifact.get("numeric_features", URL_NUMERIC_FEATURES)],
            [float(val) for val in _raw_artifact.get("feature_importances", [])],
        )
    )
    IMPORTANCE_METHOD = str(
        _raw_artifact.get("importance_method", "standardized_linear_magnitude")
    )
    MODEL_CV_METRICS = _raw_artifact.get("cv_metrics", {})
elif isinstance(_raw_artifact, dict) and "model" in _raw_artifact:
    MODEL_BUNDLE = _raw_artifact
    SCHEMA_VERSION = int(_raw_artifact.get("schema_version", 2))
    model = _raw_artifact["model"]
    MODEL_TYPE = str(_raw_artifact.get("model_type", "Ensemble"))
    OPTIMAL_THRESHOLD = float(_raw_artifact.get("optimal_threshold", 0.5))
    GLOBAL_FEATURE_IMPORTANCES = dict(
        zip(
            [str(name) for name in _raw_artifact.get("features", [])],
            [float(val) for val in _raw_artifact.get("feature_importances", [])],
        )
    )
    IMPORTANCE_METHOD = str(
        _raw_artifact.get("importance_method", "model_feature_importances")
    )
    MODEL_CV_METRICS = _raw_artifact.get("cv_metrics", {})
else:
    MODEL_BUNDLE = None
    SCHEMA_VERSION = 1
    model = _raw_artifact
    MODEL_TYPE = type(model).__name__
    OPTIMAL_THRESHOLD = 0.5
    GLOBAL_FEATURE_IMPORTANCES = {}
    IMPORTANCE_METHOD = "model_feature_importances"
    MODEL_CV_METRICS = {}

_LOADED_PRODUCTION_MODEL = model

# Never display statistical ML output as absolute 0% or 100% certainty.
MIN_PROBABILITY = 0.005
MAX_PROBABILITY = 0.995


# ============================================================
# LEGACY 30-FEATURE SCHEMA (FOR COVERAGE & COMPATIBILITY)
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

KNOWN_UNAVAILABLE_FEATURES = [
    "domain_registration_length",
    "age_of_domain",
    "web_traffic",
    "page_rank",
    "google_index",
    "links_pointing_to_page",
    "statistical_report",
]

MEASURABLE_FEATURES = [
    feature
    for feature in MODEL_FEATURES
    if feature not in KNOWN_UNAVAILABLE_FEATURES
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


def _model_input_columns():
    feature_names = getattr(model, "feature_names_in_", None)
    if feature_names is not None and len(feature_names) > 0:
        return [str(name) for name in feature_names]
    return MODEL_FEATURES


def _uses_missing_values(columns):
    return len(columns) != len(MODEL_FEATURES)


def _build_model_input(features, unmeasured_features=None):
    if not isinstance(features, dict):
        raise TypeError("features must be a dictionary")

    columns = _model_input_columns()
    use_nan = _uses_missing_values(columns)
    unmeasured = set(unmeasured_features or ())

    row = {}
    missing_features = []
    invalid_features = []

    for feature in MODEL_FEATURES:
        if feature not in features:
            row[feature] = float("nan") if use_nan else 0
            missing_features.append(feature)
            continue

        value = features[feature]

        if not _valid_numeric_value(value):
            row[feature] = float("nan") if use_nan else 0
            invalid_features.append(feature)
            continue

        if use_nan and feature in unmeasured:
            row[feature] = float("nan")
        else:
            row[feature] = value

    input_data = pd.DataFrame(
        [[row.get(feature, float("nan") if use_nan else 0) for feature in columns]],
        columns=columns,
    )

    return input_data, missing_features, invalid_features


def _valid_probability(value):
    if not _valid_numeric_value(value):
        return False

    try:
        numeric_value = float(value)
    except (OverflowError, TypeError, ValueError):
        return False

    return 0.0 <= numeric_value <= 1.0


def _apply_platt(raw_prob: float, a: float, b: float) -> float:
    eps = 1e-5
    clipped = min(max(raw_prob, eps), 1.0 - eps)
    logit = math.log(clipped / (1.0 - clipped))
    return 1.0 / (1.0 + math.exp(-(a * logit + b)))


def _predict_v3_worldwide(raw_url: str) -> tuple[int, float, float, float, dict]:
    bundle = MODEL_BUNDLE
    text, num, _ = extract_url_representation(raw_url)
    vectorizer = bundle["vectorizer"]
    scaler = bundle["scaler"]
    lr = bundle["lr_model"]
    hgb = bundle["hgb_model"]
    w_lr, w_hgb = bundle.get("blend_weights", [0.60, 0.40])

    x_num_scaled = scaler.transform([num])
    x_comb = hstack([vectorizer.transform([text]), csr_matrix(x_num_scaled)], format="csr")

    p_lr = float(lr.predict_proba(x_comb)[0, 1])
    p_hgb = float(hgb.predict_proba([num])[0, 1])
    raw_blend = w_lr * p_lr + w_hgb * p_hgb

    calibrated = _apply_platt(
        raw_blend,
        float(bundle.get("platt_a", 1.0)),
        float(bundle.get("platt_b", 0.0)),
    )
    phish_prob = min(max(calibrated, MIN_PROBABILITY), MAX_PROBABILITY)
    legit_prob = 1.0 - phish_prob

    # Keep balanced threshold >= 0.48 so clean roots like example.com aren't
    # flipped unnecessarily by an overly aggressive F1 threshold.
    threshold = min(max(OPTIMAL_THRESHOLD, 0.48), 0.55)
    prediction = -1 if phish_prob >= threshold else 1
    details = {
        "decision_threshold": round(threshold, 3),
        "component_probabilities": {
            "tfidf_logistic": round(min(max(p_lr, MIN_PROBABILITY), MAX_PROBABILITY), 4),
            "hgb_numeric": round(min(max(p_hgb, MIN_PROBABILITY), MAX_PROBABILITY), 4),
        },
    }
    return prediction, phish_prob, legit_prob, threshold, details


# ============================================================
# LOCAL PER-URL FEATURE ATTRIBUTION
# ============================================================

def explain_local_contributions(
    features,
    unmeasured_features=None,
    raw_url=None,
    top_k=8,
):
    """
    Estimate each feature's directional impact on this URL's phishing
    probability. Positive impact pushes toward phishing; negative pushes
    toward legitimate.
    """
    is_production_bundle = (
        MODEL_BUNDLE is not None and model is _LOADED_PRODUCTION_MODEL
    )

    if is_production_bundle and SCHEMA_VERSION == 3 and isinstance(raw_url, str) and raw_url.strip():
        bundle = MODEL_BUNDLE
        feature_names = [
            str(n) for n in bundle.get("numeric_features", URL_NUMERIC_FEATURES)
        ]
        _, num, _ = extract_url_representation(raw_url)
        scaler = bundle["scaler"]
        lr = bundle["lr_model"]
        z = scaler.transform([num])[0]
        num_coefs = lr.coef_[0, -len(feature_names):]

        # First-order probability contribution approximation using calibrated p.
        try:
            _, phish_prob, _, _, _ = _predict_v3_worldwide(raw_url)
            scale = max(phish_prob * (1.0 - phish_prob), 0.05)
        except Exception:
            scale = 0.25

        contributions = []
        for name, value, zi, coef in zip(feature_names, num, z, num_coefs):
            raw_impact = float(coef * zi) * scale
            if not math.isfinite(raw_impact) or abs(raw_impact) < 0.005:
                continue
            contributions.append({
                "feature": name,
                "value": round(float(value), 4),
                "impact": round(max(min(raw_impact, 0.5), -0.5), 4),
                "direction": "phishing" if raw_impact > 0 else "legitimate",
            })

        contributions.sort(key=lambda item: abs(item["impact"]), reverse=True)
        return contributions[:top_k]

    # Legacy v2 leave-one-out path (for NaN-aware tabular models).
    if not isinstance(features, dict):
        return []

    columns = _model_input_columns()
    if not _uses_missing_values(columns) or not hasattr(model, "predict_proba"):
        return []
    if not hasattr(model, "classes_"):
        return []

    classes = [int(c) for c in model.classes_]
    if -1 not in classes:
        return []
    phish_idx = classes.index(-1)

    input_data, _, _ = _build_model_input(
        features,
        unmeasured_features=unmeasured_features,
    )
    base_row = input_data.iloc[0]
    measured_cols = [col for col in columns if pd.notna(base_row[col])]
    if not measured_cols:
        return []

    rows = [base_row.to_dict()]
    for col in measured_cols:
        perturbed = base_row.to_dict()
        perturbed[col] = float("nan")
        rows.append(perturbed)

    batch = pd.DataFrame(rows, columns=columns)
    try:
        probs = model.predict_proba(batch)[:, phish_idx]
    except Exception:
        return []

    base_prob = float(probs[0])
    if not math.isfinite(base_prob):
        return []

    contributions = []
    for idx, col in enumerate(measured_cols, start=1):
        masked_prob = float(probs[idx])
        if not math.isfinite(masked_prob):
            continue
        delta = round(base_prob - masked_prob, 4)
        if abs(delta) < 0.002:
            continue
        contributions.append({
            "feature": col,
            "value": float(base_row[col]),
            "impact": delta,
            "direction": "phishing" if delta > 0 else "legitimate",
        })

    contributions.sort(key=lambda item: abs(item["impact"]), reverse=True)
    return contributions[:top_k]


# ============================================================
# PREDICT PHISHING
# ============================================================

def predict_phishing(features, unmeasured_features=None, raw_url=None):
    is_production_bundle = (
        MODEL_BUNDLE is not None and model is _LOADED_PRODUCTION_MODEL
    )

    if not isinstance(features, dict):
        raise TypeError("features must be a dictionary")

    _, missing_features, invalid_features = _build_model_input(
        features,
        unmeasured_features=unmeasured_features,
    )
    input_complete = not missing_features and not invalid_features

    # Primary v3 worldwide URL hybrid model path
    if is_production_bundle and SCHEMA_VERSION == 3 and isinstance(raw_url, str) and raw_url.strip():
        prediction, phish_prob, legit_prob, threshold, details = _predict_v3_worldwide(raw_url)
        label = "phishing" if prediction == -1 else "legitimate"
        confidence = max(phish_prob, legit_prob)
        return {
            "prediction": prediction,
            "label": label,
            "confidence": round(confidence, 4),
            "phishing_probability": round(phish_prob, 4),
            "legitimate_probability": round(legit_prob, 4),
            "decision_threshold": details["decision_threshold"],
            "component_probabilities": details["component_probabilities"],
            "model_type": MODEL_TYPE,
            "input_complete": input_complete,
            "missing_features": missing_features,
            "invalid_features": invalid_features,
            "known_unavailable_features": KNOWN_UNAVAILABLE_FEATURES.copy(),
        }

    # Compatibility path for legacy v2 bundles, unit-test FakeModels, or
    # callers without raw_url.
    input_data, missing_features, invalid_features = _build_model_input(
        features,
        unmeasured_features=unmeasured_features,
    )
    threshold = OPTIMAL_THRESHOLD if is_production_bundle else 0.5

    if is_production_bundle and SCHEMA_VERSION == 3:
        # Never run raw_url-less 30-feature vector directly through the
        # 35k-column TF-IDF logistic model; return unknown cleanly.
        return {
            "prediction": 0,
            "label": "unknown",
            "confidence": None,
            "phishing_probability": None,
            "legitimate_probability": None,
            "decision_threshold": round(min(max(OPTIMAL_THRESHOLD, 0.48), 0.55), 3),
            "model_type": MODEL_TYPE,
            "input_complete": input_complete,
            "missing_features": missing_features,
            "invalid_features": invalid_features,
            "known_unavailable_features": KNOWN_UNAVAILABLE_FEATURES.copy(),
        }

    prediction = int(model.predict(input_data)[0])

    confidence = None
    phishing_probability = None
    legitimate_probability = None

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

            if is_production_bundle and phishing_probability is not None:
                prediction = -1 if phishing_probability >= threshold else 1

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
            available_probabilities = [
                probability
                for probability in valid_probabilities
                if probability is not None
            ]

            if available_probabilities:
                confidence = max(available_probabilities)

    if prediction == -1:
        label = "phishing"
    elif prediction == 1:
        label = "legitimate"
    else:
        label = "unknown"

    input_complete = not missing_features and not invalid_features

    return {
        "prediction": prediction,
        "label": label,
        "confidence": confidence,
        "phishing_probability": phishing_probability,
        "legitimate_probability": legitimate_probability,
        "decision_threshold": threshold,
        "model_type": MODEL_TYPE if is_production_bundle else type(model).__name__,
        "input_complete": input_complete,
        "missing_features": missing_features,
        "invalid_features": invalid_features,
        "known_unavailable_features": KNOWN_UNAVAILABLE_FEATURES.copy(),
    }
