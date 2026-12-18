
import joblib
import pandas as pd

from pathlib import Path


# ============================================================
# LOCATE TRAINED MODEL
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[3]

MODEL_PATH = BASE_DIR / "ml" / "models" / "phishing_model.pkl"


# ============================================================
# LOAD MODEL
# ============================================================

model = joblib.load(MODEL_PATH)


# ============================================================
# MODEL FEATURES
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


# ============================================================
# PREDICT PHISHING
# ============================================================

def predict_phishing(features: dict):

    # --------------------------------------------------------
    # BUILD ALL 30 MODEL FEATURES
    # --------------------------------------------------------

    row = {
        feature: features.get(feature, 0)
        for feature in MODEL_FEATURES
    }

    input_data = pd.DataFrame(
        [[row[feature] for feature in MODEL_FEATURES]],
        columns=MODEL_FEATURES
    )

    # --------------------------------------------------------
    # MODEL CLASS PREDICTION
    # --------------------------------------------------------

    prediction = int(model.predict(input_data)[0])

    # --------------------------------------------------------
    # INITIALIZE PROBABILITIES
    # --------------------------------------------------------

    confidence = None
    phishing_probability = None
    legitimate_probability = None

    # --------------------------------------------------------
    # EXTRACT CLASS PROBABILITIES
    # --------------------------------------------------------

    if hasattr(model, "predict_proba"):

        probabilities = model.predict_proba(input_data)[0]

        confidence = float(max(probabilities))

        if hasattr(model, "classes_"):

            class_probabilities = {
                int(class_label): float(probability)
                for class_label, probability in zip(
                    model.classes_,
                    probabilities
                )
            }

            phishing_probability = class_probabilities.get(-1)

            legitimate_probability = class_probabilities.get(1)

    # --------------------------------------------------------
    # MAP PREDICTION LABEL
    #
    # -1 = phishing
    #  1 = legitimate
    # --------------------------------------------------------

    if prediction == -1:
        label = "phishing"

    elif prediction == 1:
        label = "legitimate"

    else:
        label = "unknown"

    # --------------------------------------------------------
    # RETURN RESULT
    # --------------------------------------------------------

    return {
        "prediction": prediction,
        "label": label,
        "confidence": confidence,
        "phishing_probability": phishing_probability,
        "legitimate_probability": legitimate_probability
    }
