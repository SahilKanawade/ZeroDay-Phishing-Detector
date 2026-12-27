
import math
from types import SimpleNamespace

import pytest

from backend.app.services import explainability


@pytest.fixture
def base_inputs():
    return {
        "url_features": {},
        "domain_features": {},
        "html_features": {
            "page_reachable": True,
            "html_analyzed": True,
        },
        "prediction": {
            "prediction": 1,
            "confidence": 0.91,
            "input_complete": True,
            "missing_features": [],
            "invalid_features": [],
            "known_unavailable_features": [],
        },
        "threat_intelligence": {
            "threat_score": 0,
            "threat_level": "low",
            "threat_indicators": [],
        },
        "model_features": {},
    }


def run_explanation(data):
    return explainability.explain_prediction(
        data["url_features"],
        data["domain_features"],
        data["html_features"],
        data["prediction"],
        data["threat_intelligence"],
        data["model_features"],
    )


# ==========================================================
# MACHINE-LEARNING LABELS
# ==========================================================

def test_phishing_prediction_label(base_inputs):
    base_inputs["prediction"]["prediction"] = -1

    result = run_explanation(base_inputs)

    assert result["ml_explanation"]["prediction"] == "phishing"


def test_legitimate_prediction_label(base_inputs):
    base_inputs["prediction"]["prediction"] = 1

    result = run_explanation(base_inputs)

    assert result["ml_explanation"]["prediction"] == "legitimate"


@pytest.mark.parametrize(
    "prediction",
    [None, 0, 2, "unknown", "phishing", "legitimate"],
)
def test_unrecognized_prediction_is_unknown(base_inputs, prediction):
    base_inputs["prediction"]["prediction"] = prediction

    result = run_explanation(base_inputs)

    assert result["ml_explanation"]["prediction"] == "unknown"
    assert any(
        "prediction is missing or unrecognized" in warning
        for warning in result["warnings"]
    )


@pytest.mark.parametrize("prediction", [True, False])
def test_boolean_prediction_is_unknown(base_inputs, prediction):
    base_inputs["prediction"]["prediction"] = prediction

    result = run_explanation(base_inputs)

    assert result["ml_explanation"]["prediction"] == "unknown"


# ==========================================================
# CONFIDENCE VALIDATION
# ==========================================================

@pytest.mark.parametrize(
    "confidence",
    [None, "0.9", float("nan"), float("inf"), -0.1, 1.1, True],
)
def test_invalid_confidence_is_rejected(base_inputs, confidence):
    base_inputs["prediction"]["confidence"] = confidence

    result = run_explanation(base_inputs)

    assert result["ml_explanation"]["confidence"] is None
    assert any(
        "confidence value is unavailable" in warning
        for warning in result["warnings"]
    )


def test_valid_confidence_is_rounded(base_inputs):
    base_inputs["prediction"]["confidence"] = 0.912345

    result = run_explanation(base_inputs)

    assert result["ml_explanation"]["confidence"] == 0.9123


def test_confidence_note_explains_probability_limitation(base_inputs):
    result = run_explanation(base_inputs)

    note = result["ml_explanation"]["note"].lower()

    assert "not a calibrated guarantee" in note


# ==========================================================
# INPUT QUALITY
# ==========================================================

def test_incomplete_input_adds_warning(base_inputs):
    base_inputs["prediction"]["input_complete"] = False

    result = run_explanation(base_inputs)

    assert any(
        "incomplete input features" in warning
        for warning in result["warnings"]
    )


def test_missing_features_are_reported(base_inputs):
    base_inputs["prediction"]["missing_features"] = [
        "domain_registration_length",
        "age_of_domain",
    ]

    result = run_explanation(base_inputs)

    assert "domain_registration_length" in result["unavailable_features"]
    assert "age_of_domain" in result["unavailable_features"]


def test_invalid_features_are_reported(base_inputs):
    base_inputs["prediction"]["invalid_features"] = ["url_length"]

    result = run_explanation(base_inputs)

    assert "url_length" in result["unavailable_features"]
    assert any(
        "invalid values" in warning
        for warning in result["warnings"]
    )


def test_known_unavailable_features_are_reported(base_inputs):
    base_inputs["prediction"]["known_unavailable_features"] = [
        "page_rank",
        "google_index",
    ]

    result = run_explanation(base_inputs)

    assert "page_rank" in result["unavailable_features"]
    assert "google_index" in result["unavailable_features"]
    assert any(
        "not currently measured" in warning
        for warning in result["warnings"]
    )


def test_unavailable_features_are_deduplicated(base_inputs):
    base_inputs["prediction"]["missing_features"] = [
        "page_rank",
        "url_length",
    ]
    base_inputs["prediction"]["known_unavailable_features"] = [
        "page_rank",
    ]

    result = run_explanation(base_inputs)

    assert result["unavailable_features"].count("page_rank") == 1


# ==========================================================
# HTML AVAILABILITY AND EVIDENCE
# ==========================================================

def test_unreachable_html_is_reported_as_unavailable(base_inputs):
    base_inputs["html_features"]["page_reachable"] = False

    result = run_explanation(base_inputs)

    assert "iframe" in result["unavailable_features"]
    assert any(
        "webpage could not be fully analyzed" in warning
        for warning in result["warnings"]
    )


def test_unanalyzed_html_is_reported_as_unavailable(base_inputs):
    base_inputs["html_features"]["html_analyzed"] = False

    result = run_explanation(base_inputs)

    assert "request_url" in result["unavailable_features"]


def test_password_input_is_reported(base_inputs):
    base_inputs["html_features"]["password_inputs"] = 1

    result = run_explanation(base_inputs)

    assert any(
        item["indicator"] == "Password input"
        for item in result["observed_evidence"]
    )


def test_external_form_action_is_reported(base_inputs):
    base_inputs["html_features"]["external_form_actions"] = 1

    result = run_explanation(base_inputs)

    assert any(
        item["indicator"] == "External form submission"
        for item in result["observed_evidence"]
    )


def test_suspicious_javascript_is_reported(base_inputs):
    base_inputs["html_features"]["suspicious_javascript"] = True

    result = run_explanation(base_inputs)

    assert any(
        item["indicator"] == "Suspicious JavaScript"
        for item in result["observed_evidence"]
    )


# ==========================================================
# URL AND TLS EVIDENCE
# ==========================================================

def test_url_scheme_alone_does_not_prove_https(base_inputs):
    base_inputs["url_features"]["url"] = "https://example.com"

    result = run_explanation(base_inputs)

    assert not any(
        item["indicator"] == "HTTPS"
        for item in result["positive_indicators"]
    )


def test_verified_tls_state_adds_https_indicator(base_inputs):
    base_inputs["model_features"]["sslfinal_state"] = 1

    result = run_explanation(base_inputs)

    https_items = [
        item for item in result["positive_indicators"]
        if item["indicator"] == "HTTPS"
    ]

    assert len(https_items) == 1
    assert "does not prove" in https_items[0]["explanation"]


@pytest.mark.parametrize(
    "ssl_state",
    [0, -1, None, "1", True],
)
def test_unverified_tls_state_does_not_add_https_indicator(
    base_inputs,
    ssl_state,
):
    base_inputs["model_features"]["sslfinal_state"] = ssl_state

    result = run_explanation(base_inputs)

    assert not any(
        item["indicator"] == "HTTPS"
        for item in result["positive_indicators"]
    )


# ==========================================================
# DNS EVIDENCE
# ==========================================================

def test_dns_failure_is_reported(base_inputs):
    base_inputs["domain_features"]["domain_exists"] = False

    result = run_explanation(base_inputs)

    assert any(
        item["indicator"] == "DNS resolution failure"
        for item in result["observed_evidence"]
    )

    assert any(
        "DNS resolution failed" in warning
        for warning in result["warnings"]
    )


def test_dns_record_is_a_positive_indicator(base_inputs):
    base_inputs["domain_features"]["dns_record"] = True

    result = run_explanation(base_inputs)

    assert any(
        item["indicator"] == "DNS record detected"
        for item in result["positive_indicators"]
    )


# ==========================================================
# THREAT INTELLIGENCE
# ==========================================================

@pytest.mark.parametrize(
    "level",
    [None, "", "critical", "unknown", 1, [], {}],
)
def test_invalid_threat_levels_become_unknown(base_inputs, level):
    base_inputs["threat_intelligence"]["threat_level"] = level

    result = run_explanation(base_inputs)

    assert result["threat_intelligence"]["level"] == "unknown"
    assert any(
        "threat-intelligence level is missing or unrecognized" in warning
        for warning in result["warnings"]
    )


@pytest.mark.parametrize(
    "level, expected",
    [
        ("low", "low"),
        ("medium", "medium"),
        ("high", "high"),
        ("HIGH", "high"),
        (" Medium ", "medium"),
    ],
)
def test_valid_threat_levels_are_normalized(
    base_inputs,
    level,
    expected,
):
    base_inputs["threat_intelligence"]["threat_level"] = level

    result = run_explanation(base_inputs)

    assert result["threat_intelligence"]["level"] == expected


def test_high_threat_level_changes_summary(base_inputs):
    base_inputs["threat_intelligence"]["threat_level"] = "high"

    result = run_explanation(base_inputs)

    assert result["summary"] == "High-risk indicators were detected."


def test_positive_threat_score_is_reported(base_inputs):
    base_inputs["threat_intelligence"]["threat_score"] = 35

    result = run_explanation(base_inputs)

    assert result["threat_intelligence"]["score"] == 35.0
    assert any(
        item["indicator"] == "Threat score"
        for item in result["observed_evidence"]
    )


def test_oversized_integer_is_not_a_finite_number():
    assert explainability._is_finite_number(10**10000) is False


def test_oversized_integer_threat_score_does_not_crash(base_inputs):
    base_inputs["threat_intelligence"]["threat_score"] = 10**10000

    result = run_explanation(base_inputs)

    assert result["threat_intelligence"]["score"] == 0


def test_boolean_threat_score_is_rejected(base_inputs):
    base_inputs["threat_intelligence"]["threat_score"] = True

    result = run_explanation(base_inputs)

    assert result["threat_intelligence"]["score"] == 0


# ==========================================================
# GLOBAL MODEL FEATURE IMPORTANCE
# ==========================================================

def test_global_importance_scope_is_explicit(base_inputs):
    result = run_explanation(base_inputs)

    assert "global model-level importance" in (
        result["feature_importance_scope"].lower()
    )
    assert "individual url" in (
        result["feature_importance_scope"].lower()
    )


def test_global_importance_returns_empty_without_model_importances(
    base_inputs,
    monkeypatch,
):
    monkeypatch.setattr(
        explainability,
        "model",
        SimpleNamespace(),
    )

    result = run_explanation(base_inputs)

    assert result["global_model_feature_importance"] == []


def test_global_importance_is_limited_to_ten_features(
    base_inputs,
    monkeypatch,
):
    monkeypatch.setattr(
        explainability,
        "model",
        SimpleNamespace(
            feature_importances_=[
                1 / len(explainability.MODEL_FEATURES)
            ] * len(explainability.MODEL_FEATURES)
        ),
    )

    result = run_explanation(base_inputs)

    assert len(result["global_model_feature_importance"]) == 10


def test_invalid_global_importances_are_ignored(
    base_inputs,
    monkeypatch,
):
    values = [0.1] * len(explainability.MODEL_FEATURES)
    values[0] = float("nan")

    monkeypatch.setattr(
        explainability,
        "model",
        SimpleNamespace(feature_importances_=values),
    )

    result = run_explanation(base_inputs)

    assert all(
        math.isfinite(item["importance"])
        for item in result["global_model_feature_importance"]
    )


# ==========================================================
# MALFORMED INPUT HANDLING
# ==========================================================

def test_none_inputs_do_not_crash():
    result = explainability.explain_prediction(
        None,
        None,
        None,
        None,
        None,
        None,
    )

    assert isinstance(result, dict)
    assert result["ml_explanation"]["prediction"] == "unknown"
    assert isinstance(result["warnings"], list)


def test_non_dictionary_inputs_do_not_crash():
    result = explainability.explain_prediction(
        [],
        "invalid",
        123,
        [],
        [],
        [],
    )

    assert isinstance(result, dict)
    assert result["ml_explanation"]["prediction"] == "unknown"


def test_warning_messages_are_deduplicated(base_inputs):
    base_inputs["prediction"]["input_complete"] = False
    base_inputs["prediction"]["invalid_features"] = ["url_length"]
    base_inputs["prediction"]["known_unavailable_features"] = [
        "page_rank"
    ]

    result = run_explanation(base_inputs)

    assert len(result["warnings"]) == len(set(result["warnings"]))


def test_scored_url_and_popup_indicators_are_explained(base_inputs):
    base_inputs["url_features"].update({
        "brand_impersonation": True,
        "brand_matches": ["paypal"],
        "url_length": -1,
        "raw_url_length": 120,
        "double_slash_redirecting": -1,
        "https_token": -1,
    })
    base_inputs["html_features"]["popup_behavior"] = True

    result = run_explanation(base_inputs)
    indicators = {item["indicator"] for item in result["observed_evidence"]}

    assert "Possible brand impersonation" in indicators
    assert "Long URL" in indicators
    assert "Double-slash redirect pattern" in indicators
    assert "HTTPS token in hostname" in indicators
    assert "Popup behavior" in indicators
    assert result["summary"] == "High-risk indicators were detected."
