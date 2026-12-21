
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
            "input_complete": True,
            "known_unavailable_features": [],
            "missing_features": [],
            "invalid_features": [],
        },
        "threat_intelligence": {
            "threat_score": 0,
            "threat_level": "low",
            "threat_indicators": [],
            "reputation_status": "checked",
        },
    }


def test_complete_model_input_is_reported():
    result = calculate_risk(**base_inputs())

    assert result["model_input_complete"] is True
    assert result["model_input_coverage"] == {
        "known_unavailable_features": [],
        "expected_missing_features": [],
        "unexpected_missing_features": [],
        "invalid_features": [],
    }


def test_legacy_prediction_reports_unknown_input_completeness():
    data = base_inputs()
    data["prediction"].pop("input_complete")

    result = calculate_risk(**data)

    assert result["model_input_complete"] is None


def test_expected_and_unexpected_missing_features_are_separated():
    data = base_inputs()
    data["prediction"].update({
        "input_complete": False,
        "known_unavailable_features": [
            "age_of_domain",
            "page_rank",
        ],
        "missing_features": [
            "age_of_domain",
            "page_rank",
            "url_length",
        ],
        "invalid_features": [],
    })

    result = calculate_risk(**data)

    assert result["model_input_complete"] is False
    assert result["model_input_coverage"] == {
        "known_unavailable_features": [
            "age_of_domain",
            "page_rank",
        ],
        "expected_missing_features": [
            "age_of_domain",
            "page_rank",
        ],
        "unexpected_missing_features": [
            "url_length",
        ],
        "invalid_features": [],
    }


def test_invalid_features_are_reported_in_coverage():
    data = base_inputs()
    data["prediction"].update({
        "input_complete": False,
        "invalid_features": [
            "url_length",
            "url_length",
        ],
    })

    result = calculate_risk(**data)

    assert result["model_input_complete"] is False
    assert result["model_input_coverage"]["invalid_features"] == [
        "url_length"
    ]


def test_model_coverage_does_not_change_existing_risk_verdict():
    data = base_inputs()
    data["prediction"].update({
        "input_complete": False,
        "known_unavailable_features": ["age_of_domain"],
        "missing_features": ["age_of_domain"],
    })

    result = calculate_risk(**data)

    assert result["risk_score"] == 0
    assert result["verdict"] == "inconclusive"
    assert result["analysis_complete"] is False
