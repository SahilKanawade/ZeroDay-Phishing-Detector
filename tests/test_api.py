
import logging

from fastapi.testclient import TestClient

from backend.app.main import app


client = TestClient(app)


def test_root_endpoint():
    response = client.get("/")

    assert response.status_code == 200

    data = response.json()

    assert data["project"] == "Zero-Day Phishing Detector"
    assert data["status"] == "running"


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200

    assert response.json() == {
        "status": "healthy"
    }


def test_api_documentation_available():
    response = client.get("/openapi.json")

    assert response.status_code == 200

    data = response.json()

    assert data["info"]["title"] == "Zero-Day Phishing Detector"
    assert "/analyze-url" in data["paths"]


def test_analyze_url_rejects_empty_url():
    response = client.post(
        "/analyze-url",
        json={"url": ""}
    )

    assert response.status_code == 422


def test_analyze_url_rejects_whitespace_url():
    response = client.post(
        "/analyze-url",
        json={"url": "     "}
    )

    assert response.status_code == 422


def test_analyze_url_rejects_oversized_url():
    response = client.post(
        "/analyze-url",
        json={"url": "a" * 4097}
    )

    assert response.status_code == 422


def test_analyze_url_rejects_missing_url():
    response = client.post(
        "/analyze-url",
        json={}
    )

    assert response.status_code == 422


def test_analyze_url_success(monkeypatch):
    from backend.app import main

    monkeypatch.setattr(
        main,
        "analyze_url",
        lambda url: {"url_length": len(url)}
    )

    monkeypatch.setattr(
        main,
        "analyze_domain",
        lambda url: {"dns_status": "resolved"}
    )

    monkeypatch.setattr(
        main,
        "analyze_html",
        lambda url: {
            "page_reachable": True,
            "html_analyzed": True
        }
    )

    monkeypatch.setattr(
        main,
        "build_model_features",
        lambda url, domain, html: {"feature_count": 30}
    )

    monkeypatch.setattr(
        main,
        "predict_phishing",
        lambda features, **_kwargs: {
            "prediction": 1,
            "label": "legitimate",
            "confidence": 0.95,
            "phishing_probability": 0.05,
            "legitimate_probability": 0.95
        }
    )

    monkeypatch.setattr(
        main,
        "analyze_threat_intelligence",
        lambda url: {"threat_score": 0}
    )

    monkeypatch.setattr(
        main,
        "calculate_risk",
        lambda url, domain, html, prediction, threat: {
            "risk_score": 5,
            "risk_level": "low"
        }
    )

    monkeypatch.setattr(
        main,
        "explain_prediction",
        lambda url, domain, html, prediction, threat, features, **_kwargs: {
            "summary": "Test explanation"
        }
    )

    response = client.post(
        "/analyze-url",
        json={"url": "https://example.com"}
    )

    assert response.status_code == 200

    data = response.json()

    assert data["url"] == "https://example.com"
    assert "url_analysis" in data
    assert "domain_analysis" in data
    assert "html_analysis" in data
    assert "model_features" in data
    assert "feature_coverage" in data
    assert "prediction" in data
    assert "threat_intelligence" in data
    assert "risk_assessment" in data
    assert "explanation" in data

    assert data["prediction"]["prediction"] == 1
    assert data["prediction"]["label"] == "legitimate"
    assert data["prediction"]["confidence"] == 0.95
    assert data["prediction"]["phishing_probability"] == 0.05
    assert data["prediction"]["legitimate_probability"] == 0.95

    assert data["risk_assessment"]["risk_score"] == 5


def test_unexpected_error_returns_safe_response(
    monkeypatch,
    caplog
):
    from backend.app import main

    def raise_internal_error(url):
        raise RuntimeError(
            "SECRET_INTERNAL_DATABASE_ERROR"
        )

    monkeypatch.setattr(
        main,
        "analyze_url",
        raise_internal_error
    )

    with caplog.at_level(logging.ERROR):
        response = client.post(
            "/analyze-url",
            json={"url": "https://example.com"}
        )

    assert response.status_code == 500

    data = response.json()

    assert data["detail"] == (
        "Analysis could not be completed. "
        "Please try again later."
    )

    assert "SECRET_INTERNAL_DATABASE_ERROR" not in response.text

    assert "Unexpected error during URL analysis" in caplog.text
    assert "SECRET_INTERNAL_DATABASE_ERROR" in caplog.text


def test_invalid_scheme_and_port_return_422():
    for bad_url in ("ftp://example.com", "javascript:alert(1)", "http://example.com:99999"):
        response = client.post("/analyze-url", json={"url": bad_url})
        assert response.status_code == 422


def test_rate_limiter_returns_429(monkeypatch):
    from backend.app import main

    monkeypatch.setattr(main, "RATE_LIMIT_REQUESTS", 2)
    monkeypatch.setattr(main, "RATE_LIMIT_WINDOW_SECONDS", 60)
    with main._rate_limit_lock:
        main._rate_limit_buckets.clear()

    assert main._check_rate_limit("203.0.113.10") is None
    assert main._check_rate_limit("203.0.113.10") is None
    retry_after = main._check_rate_limit("203.0.113.10")
    assert isinstance(retry_after, int)
    assert retry_after >= 1

    with main._rate_limit_lock:
        main._rate_limit_buckets.clear()
