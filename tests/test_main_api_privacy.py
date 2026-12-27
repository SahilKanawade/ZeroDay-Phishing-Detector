
from fastapi.testclient import TestClient

from backend.app import main


def test_analyze_url_response_does_not_expose_url_secrets(monkeypatch):
    """The API response must not expose credentials, query values or fragments."""

    monkeypatch.setattr(
        main,
        "analyze_url",
        lambda url: {"url_length": len(url)},
    )
    monkeypatch.setattr(
        main,
        "analyze_domain",
        lambda url: {"domain": "example.com"},
    )
    monkeypatch.setattr(
        main,
        "analyze_html",
        lambda url: {"html_analyzed": False},
    )
    monkeypatch.setattr(
        main,
        "build_model_features",
        lambda *args: {"feature_count": 30},
    )
    monkeypatch.setattr(
        main,
        "predict_phishing",
        lambda features, **_kwargs: {"prediction": "legitimate"},
    )
    monkeypatch.setattr(
        main,
        "analyze_threat_intelligence",
        lambda url: {"status": "not_checked"},
    )
    monkeypatch.setattr(
        main,
        "calculate_risk",
        lambda *args: {"risk_score": 10},
    )
    monkeypatch.setattr(
        main,
        "explain_prediction",
        lambda *args, **_kwargs: {"explanation": "Test explanation"},
    )

    submitted_url = (
        "https://user:password@example.com/login"
        "?token=super_secret_token"
        "&session=private_session"
        "#private_fragment"
    )

    with TestClient(main.app) as client:
        response = client.post(
            "/analyze-url",
            json={"url": submitted_url},
        )

    assert response.status_code == 200

    response_text = response.text
    response_data = response.json()

    assert response_data["url"] == main.sanitize_url(submitted_url)

    assert "user" not in response_text
    assert "password" not in response_text
    assert "super_secret_token" not in response_text
    assert "private_session" not in response_text
    assert "private_fragment" not in response_text


def test_analyze_url_response_preserves_safe_url_structure(monkeypatch):
    """Sanitization should preserve the useful URL structure."""

    monkeypatch.setattr(main, "analyze_url", lambda url: {})
    monkeypatch.setattr(main, "analyze_domain", lambda url: {})
    monkeypatch.setattr(main, "analyze_html", lambda url: {})
    monkeypatch.setattr(main, "build_model_features", lambda *args: {})
    monkeypatch.setattr(main, "predict_phishing", lambda features, **_kwargs: {})
    monkeypatch.setattr(main, "analyze_threat_intelligence", lambda url: {})
    monkeypatch.setattr(main, "calculate_risk", lambda *args: {})
    monkeypatch.setattr(main, "explain_prediction", lambda *args, **_kwargs: {})

    submitted_url = "https://example.com/login?token=secret123#section"

    with TestClient(main.app) as client:
        response = client.post(
            "/analyze-url",
            json={"url": submitted_url},
        )

    assert response.status_code == 200

    returned_url = response.json()["url"]

    assert returned_url.startswith("https://example.com/login")
    assert "secret123" not in returned_url
    assert "section" not in returned_url
