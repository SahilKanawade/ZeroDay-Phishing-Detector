
from backend.app.services.risk_engine import calculate_risk


def run_risk(domain_features):
    return calculate_risk(
        url_features={},
        domain_features=domain_features,
        html_features={"page_reachable": False},
        prediction={"prediction": 1, "confidence": 0.95},
        threat_intelligence={
            "threat_score": 0,
            "threat_level": "low",
            "threat_indicators": []
        }
    )


def test_temporary_dns_failure_adds_no_dns_penalty():
    result = run_risk({
        "domain_exists": None,
        "dns_record": None,
        "dns_status": "unknown"
    })

    assert result["risk_score"] == 0
    assert any(
        "DNS lookup could not be completed" in warning
        for warning in result["warnings"]
    )


def test_nonexistent_domain_receives_dns_penalty():
    result = run_risk({
        "domain_exists": False,
        "dns_record": False,
        "dns_status": "not_resolved"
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
        "dns_status": "resolved"
    })

    assert result["risk_score"] == 0


def test_unknown_dns_does_not_add_penalty_for_legacy_result():
    result = run_risk({
        "domain_exists": False,
        "dns_record": False
    })

    assert result["risk_score"] == 0
    assert any(
        "cause is unknown" in warning
        for warning in result["warnings"]
    )


def test_phishing_prediction_adds_ml_score():
    result = calculate_risk(
        url_features={},
        domain_features={
            "domain_exists": True,
            "dns_record": True,
            "dns_status": "resolved"
        },
        html_features={"page_reachable": False},
        prediction={
            "prediction": -1,
            "confidence": 0.90
        },
        threat_intelligence={
            "threat_score": 0,
            "threat_level": "low",
            "threat_indicators": []
        }
    )

    assert result["risk_score"] == 25
    assert result["ml_prediction"] == -1
