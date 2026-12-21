
import math
from numbers import Real
from pathlib import Path

import joblib


# ==========================================================
# LOAD MODEL
# ==========================================================

BASE_DIR = Path(__file__).resolve().parents[3]
MODEL_PATH = BASE_DIR / "ml" / "models" / "phishing_model.pkl"

model = joblib.load(MODEL_PATH)


# ==========================================================
# MODEL FEATURES
# ==========================================================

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


# ==========================================================
# FEATURE DESCRIPTIONS
# ==========================================================

FEATURE_DESCRIPTIONS = {
    "having_ip_address": "Whether the URL uses an IP address instead of a domain.",
    "url_length": "URL length category.",
    "shortining_service": "Whether a URL shortening service was detected.",
    "having_at_symbol": "Whether an @ symbol is present in the URL.",
    "double_slash_redirecting": "Whether a suspicious double-slash redirect pattern exists.",
    "prefix_suffix": "Whether a hyphen is present in the domain.",
    "having_sub_domain": "Subdomain structure of the hostname.",
    "sslfinal_state": (
        "Whether the final HTTPS connection completed TLS certificate "
        "verification. Unavailable or unverified TLS is treated as neutral."
    ),
    "domain_registration_length": "Domain registration duration.",
    "favicon": "Whether a webpage favicon was detected.",
    "port": "Port configuration of the URL.",
    "https_token": "Whether an HTTPS-related token appears in the hostname.",
    "request_url": "External resource percentage on the webpage.",
    "url_of_anchor": "External anchor-link percentage.",
    "links_in_tags": "External links found inside HTML tags.",
    "sfh": "Form submission destination.",
    "submitting_to_email": "Whether form information is submitted through email.",
    "abnormal_url": "Whether an abnormal URL characteristic was detected.",
    "redirect": "Whether URL redirection was detected.",
    "on_mouseover": "Whether suspicious mouseover behavior was detected.",
    "rightclick": "Whether right-click blocking was detected.",
    "popupwindow": "Whether popup behavior was detected.",
    "iframe": "Whether an iframe was detected.",
    "age_of_domain": "Age of the domain.",
    "dnsrecord": "Whether a DNS record was detected.",
    "web_traffic": "Website traffic information.",
    "page_rank": "Page ranking information.",
    "google_index": "Whether the page is indexed by Google.",
    "links_pointing_to_page": "Number or category of links pointing to the page.",
    "statistical_report": "Statistical reputation information.",
}


# ==========================================================
# SAFE VALUE HELPERS
# ==========================================================

def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _is_finite_number(value):
    if isinstance(value, bool) or not isinstance(value, Real):
        return False

    try:
        return math.isfinite(float(value))
    except (OverflowError, TypeError, ValueError):
        return False


def _unique_strings(values):
    result = []

    if not isinstance(values, (list, tuple, set)):
        return result

    for value in values:
        if isinstance(value, str) and value and value not in result:
            result.append(value)

    return result


def _get_ml_label(prediction):
    """
    Only recognized finite numeric model classes receive a label.
    Booleans, missing values and unexpected classes remain unknown.
    """

    value = prediction.get("prediction")

    if not _is_finite_number(value):
        return "unknown"

    if value == -1:
        return "phishing"

    if value == 1:
        return "legitimate"

    return "unknown"


def _get_confidence(prediction):
    value = prediction.get("confidence")

    if not _is_finite_number(value):
        return None

    try:
        numeric_value = float(value)
    except (OverflowError, TypeError, ValueError):
        return None

    if not 0 <= numeric_value <= 1:
        return None

    return round(numeric_value, 4)


def _get_threat_level(threat_intelligence):
    """
    Only recognized threat levels are exposed in the explanation.
    Unexpected or malformed values remain unknown.
    """

    value = threat_intelligence.get("threat_level", "unknown")

    if not isinstance(value, str):
        return "unknown"

    value = value.strip().lower()

    if value in {"low", "medium", "high"}:
        return value

    return "unknown"


# ==========================================================
# GLOBAL MODEL IMPORTANCE
# ==========================================================

def _get_global_feature_importance(model_features):
    """
    These values describe global model behaviour.
    They are NOT local explanations for the current URL.
    """

    result = []
    importances = getattr(model, "feature_importances_", None)

    if importances is None:
        return result

    try:
        if len(importances) != len(MODEL_FEATURES):
            return result

        for feature, importance in zip(MODEL_FEATURES, importances):
            if not _is_finite_number(importance):
                continue

            result.append({
                "feature": feature,
                "description": FEATURE_DESCRIPTIONS.get(
                    feature,
                    "Model feature."
                ),
                "importance": round(float(importance), 4),
                "current_value": model_features.get(feature),
            })

        result.sort(
            key=lambda item: item["importance"],
            reverse=True
        )

        return result[:10]

    except (TypeError, ValueError, AttributeError, OverflowError):
        return []


# ==========================================================
# EXPLAIN PREDICTION
# ==========================================================

def explain_prediction(
    url_features,
    domain_features,
    html_features,
    prediction,
    threat_intelligence,
    model_features
):

    url_features = _as_dict(url_features)
    domain_features = _as_dict(domain_features)
    html_features = _as_dict(html_features)
    prediction = _as_dict(prediction)
    threat_intelligence = _as_dict(threat_intelligence)
    model_features = _as_dict(model_features)

    evidence = []
    positive_indicators = []
    unavailable_features = []
    warnings = []

    # ======================================================
    # 1. URL EVIDENCE
    # ======================================================

    suspicious_keywords = url_features.get(
        "suspicious_keywords",
        []
    )

    if suspicious_keywords:
        evidence.append({
            "category": "URL",
            "indicator": "Suspicious keywords",
            "value": suspicious_keywords,
            "explanation": (
                "Credential, account or verification-related "
                "keywords were detected in the URL."
            )
        })

    if url_features.get("prefix_suffix") == -1:
        evidence.append({
            "category": "URL",
            "indicator": "Hyphenated domain",
            "value": url_features.get("hyphen_count", 0),
            "explanation": "The domain contains one or more hyphens."
        })

    if url_features.get("having_ip_address") == -1:
        evidence.append({
            "category": "URL",
            "indicator": "IP-based URL",
            "value": True,
            "explanation": (
                "The URL uses an IP address instead of a domain name."
            )
        })

    if url_features.get("having_at_symbol") == -1:
        evidence.append({
            "category": "URL",
            "indicator": "@ symbol",
            "value": True,
            "explanation": "An @ symbol was detected in the URL."
        })

    if url_features.get("shortining_service") == -1:
        evidence.append({
            "category": "URL",
            "indicator": "URL shortening",
            "value": True,
            "explanation": (
                "A URL shortening service was detected."
            )
        })

    if url_features.get("having_sub_domain") == -1:
        evidence.append({
            "category": "URL",
            "indicator": "Multiple subdomains",
            "value": True,
            "explanation": "Multiple subdomains were detected."
        })

    # ======================================================
    # 2. POSITIVE URL INDICATORS
    # ======================================================

    ssl_state = model_features.get("sslfinal_state")

    if (
        isinstance(ssl_state, int)
        and not isinstance(ssl_state, bool)
        and ssl_state == 1
    ):
        positive_indicators.append({
            "category": "URL",
            "indicator": "HTTPS",
            "explanation": (
                "The final HTTPS connection completed TLS certificate "
                "verification. Encryption does not prove that a website "
                "is trustworthy."
            )
        })

    if url_features.get("having_at_symbol") != -1:
        positive_indicators.append({
            "category": "URL",
            "indicator": "No @ symbol",
            "explanation": "No @ symbol was detected in the URL."
        })

    if url_features.get("shortining_service") != -1:
        positive_indicators.append({
            "category": "URL",
            "indicator": "No URL shortening",
            "explanation": (
                "No known URL-shortening indicator was detected."
            )
        })

    # ======================================================
    # 3. DOMAIN / DNS EVIDENCE
    # ======================================================

    if domain_features.get("domain_exists") is False:
        evidence.append({
            "category": "DOMAIN",
            "indicator": "DNS resolution failure",
            "value": False,
            "explanation": (
                "The hostname could not be resolved through DNS."
            )
        })

        warnings.append(
            "DNS resolution failed, so some domain and webpage "
            "information could not be evaluated."
        )

    elif domain_features.get("dns_record"):
        positive_indicators.append({
            "category": "DOMAIN",
            "indicator": "DNS record detected",
            "explanation": (
                "The hostname successfully returned a DNS record. "
                "This does not establish that the domain is safe."
            )
        })

    # ======================================================
    # 4. HTML AVAILABILITY
    # ======================================================

    page_reachable = html_features.get("page_reachable") is True
    html_analyzed = html_features.get("html_analyzed") is True

    if not page_reachable or not html_analyzed:
        unavailable_features.extend([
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
        ])

        warnings.append(
            "The webpage could not be fully analyzed. "
            "HTML-based indicators are unavailable or incomplete."
        )

    else:
        if html_features.get("password_inputs", 0) > 0:
            evidence.append({
                "category": "HTML",
                "indicator": "Password input",
                "value": html_features.get("password_inputs"),
                "explanation": (
                    "The webpage contains a password input field. "
                    "This is contextual evidence, not proof of phishing."
                )
            })

        if html_features.get("external_form_actions", 0) > 0:
            evidence.append({
                "category": "HTML",
                "indicator": "External form submission",
                "value": html_features.get("external_form_actions"),
                "explanation": (
                    "A form submits information to an external domain."
                )
            })

        if html_features.get("email_form_actions", 0) > 0:
            evidence.append({
                "category": "HTML",
                "indicator": "Email form submission",
                "value": html_features.get("email_form_actions"),
                "explanation": (
                    "A form submits information through an email action."
                )
            })

        if html_features.get("iframe_count", 0) > 0:
            evidence.append({
                "category": "HTML",
                "indicator": "Iframe",
                "value": html_features.get("iframe_count"),
                "explanation": (
                    "The webpage contains one or more iframes."
                )
            })

        if html_features.get("suspicious_javascript") is True:
            evidence.append({
                "category": "HTML",
                "indicator": "Suspicious JavaScript",
                "value": True,
                "explanation": (
                    "Suspicious JavaScript patterns were detected."
                )
            })

        if html_features.get("onmouseover_present") is True:
            evidence.append({
                "category": "HTML",
                "indicator": "Mouseover behavior",
                "value": True,
                "explanation": (
                    "Mouseover event behavior was detected."
                )
            })

        if html_features.get("rightclick_blocking") is True:
            evidence.append({
                "category": "HTML",
                "indicator": "Right-click blocking",
                "value": True,
                "explanation": (
                    "The webpage attempts to block right-click behavior."
                )
            })

    # ======================================================
    # 5. INPUT QUALITY / UNAVAILABLE MODEL FEATURES
    # ======================================================

    unavailable_features.extend(
        _unique_strings(prediction.get("known_unavailable_features"))
    )

    unavailable_features.extend(
        _unique_strings(prediction.get("missing_features"))
    )

    unavailable_features.extend(
        _unique_strings(prediction.get("invalid_features"))
    )

    unavailable_features = list(dict.fromkeys(unavailable_features))

    if prediction.get("input_complete") is False:
        warnings.append(
            "The machine-learning model received incomplete input "
            "features. Its prediction should be treated cautiously."
        )

    if prediction.get("invalid_features"):
        warnings.append(
            "One or more model features contained invalid values."
        )

    if prediction.get("known_unavailable_features"):
        warnings.append(
            "Some model features are not currently measured by this "
            "application. Neutral placeholders may affect prediction "
            "reliability."
        )

    # ======================================================
    # 6. THREAT INTELLIGENCE
    # ======================================================

    threat_score = threat_intelligence.get("threat_score", 0)
    threat_level = _get_threat_level(threat_intelligence)

    if threat_level == "unknown":
        warnings.append(
            "The threat-intelligence level is missing or unrecognized. "
            "Its severity cannot be established."
        )

    if not _is_finite_number(threat_score):
        threat_score = 0
    else:
        threat_score = float(threat_score)

    threat_indicators = threat_intelligence.get(
        "threat_indicators",
        []
    )

    if threat_score > 0:
        evidence.append({
            "category": "THREAT INTELLIGENCE",
            "indicator": "Threat score",
            "value": threat_score,
            "explanation": (
                f"Local threat indicators produced a score of "
                f"{threat_score}/100."
            )
        })

    if isinstance(threat_indicators, (list, tuple)):
        for indicator in threat_indicators:
            if not isinstance(indicator, str):
                continue

            if indicator.startswith("HTTPS is present"):
                continue

            evidence.append({
                "category": "THREAT INTELLIGENCE",
                "indicator": indicator,
                "value": True,
                "explanation": (
                    "This indicator contributed to the local "
                    "threat assessment."
                )
            })

    # ======================================================
    # 7. MACHINE LEARNING RESULT
    # ======================================================

    ml_label = _get_ml_label(prediction)
    ml_confidence = _get_confidence(prediction)

    if ml_label == "unknown":
        warnings.append(
            "The machine-learning prediction is missing or "
            "unrecognized. No legitimate or phishing label "
            "can be established from the model result."
        )

    if ml_confidence is None:
        warnings.append(
            "A valid machine-learning confidence value is unavailable."
        )

    ml_explanation = {
        "prediction": ml_label,
        "confidence": ml_confidence,
        "note": (
            "The confidence value is the Random Forest prediction "
            "probability. It is not a calibrated guarantee of "
            "correctness or a verified probability that the URL "
            "is safe or malicious."
        ),
        "input_complete": prediction.get("input_complete"),
        "missing_features": _unique_strings(
            prediction.get("missing_features")
        ),
        "invalid_features": _unique_strings(
            prediction.get("invalid_features")
        ),
        "known_unavailable_features": _unique_strings(
            prediction.get("known_unavailable_features")
        ),
    }

    # ======================================================
    # 8. GLOBAL MODEL IMPORTANCE
    # ======================================================

    global_feature_importance = _get_global_feature_importance(
        model_features
    )

    # ======================================================
    # 9. SUMMARY
    # ======================================================

    if threat_level == "high":
        summary = "High-risk indicators were detected."

    elif threat_level == "medium":
        summary = "Multiple suspicious indicators were detected."

    elif ml_label == "unknown":
        summary = (
            "The machine-learning result is inconclusive. "
            "Review the available evidence and analysis warnings."
        )

    elif evidence:
        summary = (
            "Potentially suspicious indicators were detected. "
            "Review the evidence before making a trust decision."
        )

    else:
        summary = (
            "No major suspicious indicators were detected by the "
            "available analysis layers. This does not guarantee safety."
        )

    # ======================================================
    # 10. FINAL EXPLANATION RESPONSE
    # ======================================================

    return {
        "summary": summary,
        "observed_evidence": evidence,
        "positive_indicators": positive_indicators,
        "unavailable_features": unavailable_features,
        "ml_explanation": ml_explanation,
        "threat_intelligence": {
            "score": threat_score,
            "level": threat_level,
        },
        "global_model_feature_importance": global_feature_importance,
        "feature_importance_scope": (
            "Global model-level importance. These values describe "
            "the model overall and do not explain an individual URL."
        ),
        "warnings": list(dict.fromkeys(warnings)),
    }
