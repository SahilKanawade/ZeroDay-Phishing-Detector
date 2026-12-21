
from backend.app.services.risk_engine import calculate_risk


def base_inputs():
    return {
        "url_features": {},
        "domain_features": {
            "domain_exists": True,
            "dns_record": True,
            "dns_status": "resolved",
        },
        "html_features": {
            "page_reachable": True,
            "html_analyzed": True,
        },
        "prediction": {
            "prediction": 1,
            "confidence": 0.95,
            "phishing_probability": 0.05,
        },
        "threat_intelligence": {
            "threat_score": 0,
            "threat_level": "low",
            "threat_indicators": [],
            "reputation_status": "checked",
        },
    }


def run_risk(domain_features):
    data = base_inputs()
    data["domain_features"] = domain_features
    data["html_features"] = {"page_reachable": False}

    return calculate_risk(**data)


def test_temporary_dns_failure_adds_no_dns_penalty():
    result = run_risk({
        "domain_exists": None,
        "dns_record": None,
        "dns_status": "unknown",
    })

    assert result["risk_score"] == 0
    assert any(
        "DNS lookup could not be completed" in warning
        for warning in result["warnings"]
    )
    assert result["verdict"] == "inconclusive"


def test_nonexistent_domain_receives_dns_penalty():
    result = run_risk({
        "domain_exists": False,
        "dns_record": False,
        "dns_status": "not_resolved",
    })

    assert result["risk_score"] == 20
    assert any(
        "nonexistent" in reason
        for reason in result["reasons"]
    )


def test_resolved_domain_receives_no_dns_penalty():
    result = run_risk({
        "domain_exists": True,
        "dns_record": True,
        "dns_status": "resolved",
    })

    assert result["risk_score"] == 0


def test_unknown_dns_does_not_add_penalty_for_legacy_result():
    result = run_risk({
        "domain_exists": False,
        "dns_record": False,
    })

    assert result["risk_score"] == 0
    assert any(
        "cause is unknown" in warning
        for warning in result["warnings"]
    )


def test_phishing_prediction_adds_ml_score():
    data = base_inputs()
    data["prediction"] = {
        "prediction": -1,
        "confidence": 0.90,
    }

    result = calculate_risk(**data)

    assert result["risk_score"] == 25
    assert result["risk_level"] == "low"
    assert result["ml_prediction"] == -1
    assert result["verdict"] == "suspicious"


def test_low_confidence_legitimate_prediction_is_not_safe():
    data = base_inputs()
    data["prediction"] = {
        "prediction": 1,
        "confidence": 0.56,
        "phishing_probability": 0.44,
    }

    result = calculate_risk(**data)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"
    assert result["verdict"] == "inconclusive"
    assert result["analysis_complete"] is False
    assert any(
        "Low-confidence legitimate prediction" in warning
        for warning in result["warnings"]
    )


def test_missing_ml_confidence_is_not_treated_as_safe():
    data = base_inputs()
    data["prediction"] = {
        "prediction": 1,
        "confidence": None,
    }

    result = calculate_risk(**data)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"
    assert result["verdict"] == "inconclusive"
    assert result["analysis_complete"] is False


def test_high_confidence_legitimate_with_complete_analysis():
    data = base_inputs()

    result = calculate_risk(**data)

    assert result["risk_score"] == 0
    assert result["verdict"] == "likely_legitimate"
    assert result["analysis_complete"] is True


def test_unreachable_page_cannot_be_confirmed_legitimate():
    data = base_inputs()
    data["html_features"] = {
        "page_reachable": False,
        "html_analyzed": False,
    }

    result = calculate_risk(**data)

    assert result["verdict"] == "inconclusive"
    assert result["analysis_complete"] is False


def test_high_threat_score_increases_risk():
    data = base_inputs()
    data["threat_intelligence"] = {
        "threat_score": 75,
        "threat_level": "high",
        "threat_indicators": ["Known malicious indicator"],
        "reputation_status": "checked",
    }

    result = calculate_risk(**data)

    assert result["risk_score"] == 20
    assert any(
        "high indicator score" in reason
        for reason in result["reasons"]
    )


def test_external_reputation_not_checked_is_reported():
    data = base_inputs()
    data["threat_intelligence"]["reputation_status"] = "not_checked"

    result = calculate_risk(**data)

    assert result["analysis_complete"] is False
    assert any(
        "External domain reputation was not verified" in warning
        for warning in result["warnings"]
    )


def test_invalid_threat_score_does_not_crash():
    data = base_inputs()
    data["threat_intelligence"]["threat_score"] = "invalid"

    result = calculate_risk(**data)

    assert result["threat_score"] == 0


def test_known_unavailable_features_prevent_legitimate_verdict():
    data = base_inputs()
    data["prediction"]["known_unavailable_features"] = [
        "age_of_domain",
        "page_rank",
    ]

    result = calculate_risk(**data)

    assert result["verdict"] == "inconclusive"
    assert result["analysis_complete"] is False
    assert any(
        "Known model features are not measured" in warning
        for warning in result["warnings"]
    )


def test_expected_missing_features_are_distinguished():
    data = base_inputs()
    data["prediction"].update({
        "input_complete": False,
        "known_unavailable_features": ["age_of_domain"],
        "missing_features": ["age_of_domain"],
        "invalid_features": [],
    })

    result = calculate_risk(**data)

    assert result["verdict"] == "inconclusive"
    assert not any(
        "Unexpected model features are missing" in warning
        for warning in result["warnings"]
    )


def test_unexpected_missing_features_are_reported():
    data = base_inputs()
    data["prediction"].update({
        "input_complete": False,
        "known_unavailable_features": ["age_of_domain"],
        "missing_features": ["url_length", "age_of_domain"],
        "invalid_features": [],
    })

    result = calculate_risk(**data)

    assert result["verdict"] == "inconclusive"
    assert any(
        "Unexpected model features are missing" in warning
        for warning in result["warnings"]
    )


def test_invalid_model_features_are_reported():
    data = base_inputs()
    data["prediction"].update({
        "input_complete": False,
        "known_unavailable_features": [],
        "missing_features": [],
        "invalid_features": ["url_length"],
    })

    result = calculate_risk(**data)

    assert result["verdict"] == "inconclusive"
    assert result["analysis_complete"] is False
    assert any(
        "Invalid model feature values" in warning
        for warning in result["warnings"]
    )


def test_incomplete_input_without_feature_details_is_reported():
    data = base_inputs()
    data["prediction"]["input_complete"] = False

    result = calculate_risk(**data)

    assert result["verdict"] == "inconclusive"
    assert any(
        "without identifying" in warning
        for warning in result["warnings"]
    )


def test_phishing_prediction_remains_suspicious_with_known_gaps():
    data = base_inputs()
    data["prediction"].update({
        "prediction": -1,
        "confidence": 0.90,
        "known_unavailable_features": ["age_of_domain"],
    })

    result = calculate_risk(**data)

    assert result["risk_score"] == 25
    assert result["risk_level"] == "low"
    assert result["verdict"] == "suspicious"
    assert result["analysis_complete"] is False


def test_original_risk_level_thresholds_are_preserved():
    data = base_inputs()

    data["url_features"] = {
        "having_ip_address": -1,
        "having_at_symbol": -1,
    }

    result = calculate_risk(**data)

    assert result["risk_score"] == 30
    assert result["risk_level"] == "low"

    data["url_features"] = {
        "having_ip_address": -1,
        "having_at_symbol": -1,
        "url_length": -1,
    }

    result = calculate_risk(**data)

    assert result["risk_score"] == 40
    assert result["risk_level"] == "medium"


def test_high_risk_level_starts_at_70():
    data = base_inputs()
    data["threat_intelligence"]["threat_score"] = 75
    data["url_features"] = {
        "having_ip_address": -1,
        "having_at_symbol": -1,
        "url_length": -1,
    }

    result = calculate_risk(**data)

    assert result["risk_score"] == 60
    assert result["risk_level"] == "medium"

    data["prediction"]["prediction"] = -1

    result = calculate_risk(**data)

    assert result["risk_score"] == 85
    assert result["risk_level"] == "high"
    assert result["verdict"] == "likely_malicious"
