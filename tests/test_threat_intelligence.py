
import pytest

from backend.app.services import threat_intelligence as ti
from backend.app.services.risk_engine import calculate_risk


TEST_URL = "https://example.com/login"


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


@pytest.fixture(autouse=True)
def clear_phishtank_cache():
    with ti._cache_lock:
        ti._cache.clear()
    yield
    with ti._cache_lock:
        ti._cache.clear()


def phishtank_payload(
    in_database=True,
    verified=True,
    valid=True,
):
    return {
        "results": {
            "url": TEST_URL,
            "in_database": in_database,
            "verified": verified,
            "valid": valid,
            "phish_id": "123456",
        }
    }


def base_risk_inputs():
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
    }


def run_risk(threat_intelligence):
    inputs = base_risk_inputs()

    return calculate_risk(
        inputs["url_features"],
        inputs["domain_features"],
        inputs["html_features"],
        inputs["prediction"],
        threat_intelligence,
    )


def test_disabled_provider_does_not_make_request(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "false")

    def unexpected_request(*args, **kwargs):
        pytest.fail("PhishTank should not be contacted when disabled")

    monkeypatch.setattr(ti.requests, "post", unexpected_request)

    result = ti._check_phishtank(TEST_URL)

    assert result["reputation_status"] == "not_checked"
    assert result["threat_intelligence_available"] is False
    assert result["phishing_match"] is False


def test_verified_valid_match_is_confirmed(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    monkeypatch.setattr(
        ti.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(
            phishtank_payload()
        ),
    )

    result = ti._check_phishtank(TEST_URL)

    assert result["reputation_status"] == "confirmed_phishing"
    assert result["threat_intelligence_available"] is True
    assert result["phishing_match"] is True
    assert result["verified"] is True
    assert result["valid"] is True
    assert result["phish_id"] == "123456"


def test_url_not_found_is_not_treated_as_safe(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    monkeypatch.setattr(
        ti.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(
            phishtank_payload(in_database=False)
        ),
    )

    result = ti._check_phishtank(TEST_URL)

    assert result["reputation_status"] == "not_found"
    assert result["threat_intelligence_available"] is True
    assert result["phishing_match"] is False


def test_unverified_record_is_not_confirmed(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    monkeypatch.setattr(
        ti.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(
            phishtank_payload(verified=False)
        ),
    )

    result = ti._check_phishtank(TEST_URL)

    assert result["reputation_status"] == "unverified"
    assert result["phishing_match"] is False


def test_invalid_record_is_not_confirmed(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    monkeypatch.setattr(
        ti.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(
            phishtank_payload(valid=False)
        ),
    )

    result = ti._check_phishtank(TEST_URL)

    assert result["reputation_status"] == "unverified"
    assert result["phishing_match"] is False


def test_provider_error_returns_unavailable(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    def failed_request(*args, **kwargs):
        raise RuntimeError("Simulated provider failure")

    monkeypatch.setattr(ti.requests, "post", failed_request)

    result = ti._check_phishtank(TEST_URL)

    assert result["reputation_status"] == "unavailable"
    assert result["threat_intelligence_available"] is False
    assert result["phishing_match"] is False


def test_malformed_provider_response_returns_unavailable(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    monkeypatch.setattr(
        ti.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(
            {"unexpected": "response"}
        ),
    )

    result = ti._check_phishtank(TEST_URL)

    assert result["reputation_status"] == "unavailable"
    assert result["phishing_match"] is False


def test_repeated_url_uses_cache(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    calls = []

    def fake_request(*args, **kwargs):
        calls.append(kwargs)
        return FakeResponse(phishtank_payload())

    monkeypatch.setattr(ti.requests, "post", fake_request)

    first = ti._check_phishtank(TEST_URL)
    second = ti._check_phishtank(TEST_URL)

    assert first["reputation_status"] == "confirmed_phishing"
    assert second["reputation_status"] == "confirmed_phishing"
    assert len(calls) == 1


def test_app_key_is_sent_when_configured(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")
    monkeypatch.setenv("PHISHTANK_APP_KEY", "test-key")

    captured = {}

    def fake_request(*args, **kwargs):
        captured.update(kwargs)
        return FakeResponse(phishtank_payload())

    monkeypatch.setattr(ti.requests, "post", fake_request)

    ti._check_phishtank(TEST_URL)

    assert captured["data"]["app_key"] == "test-key"


def test_confirmed_phishing_sets_maximum_threat_score(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    monkeypatch.setattr(
        ti.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(
            phishtank_payload()
        ),
    )

    result = ti.analyze_threat_intelligence(TEST_URL)

    assert result["reputation_status"] == "confirmed_phishing"
    assert result["phishing_match"] is True
    assert result["threat_score"] == 100
    assert result["threat_level"] == "high"
    assert any(
        "verified and online PhishTank" in indicator
        for indicator in result["threat_indicators"]
    )


# ==========================================================
# END-TO-END RISK ENGINE SCENARIOS
# ==========================================================

def test_confirmed_phishing_overrides_legitimate_ml_prediction(
    monkeypatch,
):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    monkeypatch.setattr(
        ti.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(
            phishtank_payload(
                in_database=True,
                verified=True,
                valid=True,
            )
        ),
    )

    threat_result = ti.analyze_threat_intelligence(TEST_URL)
    risk_result = run_risk(threat_result)

    assert threat_result["reputation_status"] == "confirmed_phishing"
    assert threat_result["phishing_match"] is True
    assert threat_result["threat_score"] == 100

    assert risk_result["verdict"] == "likely_malicious"
    assert risk_result["risk_score"] == 100


def test_feed_miss_does_not_create_confirmed_phishing(
    monkeypatch,
):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    monkeypatch.setattr(
        ti.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(
            phishtank_payload(
                in_database=False,
                verified=False,
                valid=False,
            )
        ),
    )

    threat_result = ti.analyze_threat_intelligence(TEST_URL)
    risk_result = run_risk(threat_result)

    assert threat_result["reputation_status"] == "not_found"
    assert threat_result["threat_intelligence_available"] is True
    assert threat_result["phishing_match"] is False

    assert risk_result["verdict"] != "likely_malicious"


def test_provider_outage_produces_inconclusive_result(
    monkeypatch,
):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")

    def failed_request(*args, **kwargs):
        raise RuntimeError("Simulated provider outage")

    monkeypatch.setattr(ti.requests, "post", failed_request)

    threat_result = ti.analyze_threat_intelligence(TEST_URL)
    risk_result = run_risk(threat_result)

    assert threat_result["reputation_status"] == "unavailable"
    assert threat_result["threat_intelligence_available"] is False
    assert threat_result["phishing_match"] is False

    assert risk_result["verdict"] == "inconclusive"
    assert risk_result["analysis_complete"] is False


def test_phishtank_strips_credentials_query_and_fragment_by_default(monkeypatch):
    monkeypatch.setenv("PHISHTANK_ENABLED", "true")
    monkeypatch.delenv("PHISHTANK_INCLUDE_QUERY", raising=False)

    captured = {}

    def fake_request(*args, **kwargs):
        captured.update(kwargs)
        return FakeResponse(phishtank_payload(in_database=False))

    monkeypatch.setattr(ti.requests, "post", fake_request)

    ti._check_phishtank(
        "https://alice:pw@example.com/login?token=secret123#frag"
    )

    sent_url = captured["data"]["url"]
    assert sent_url == "https://example.com/login"
    assert "alice" not in sent_url
    assert "pw" not in sent_url
    assert "secret123" not in sent_url
    assert "frag" not in sent_url


def test_trailing_dot_suspicious_tld_is_detected():
    result = ti.analyze_threat_intelligence("https://evil.xyz./path")
    assert result["suspicious_tld"] is True
    assert result["tld"] == ".xyz"


def test_zero_day_heuristics_detect_dga_homograph_hosting_and_lures():
    dga_url = "https://xk9z2m4p7q1w8r.trycloudflare.com/urgent-login?next=https://evil.example/drop.apk"
    result = ti.analyze_threat_intelligence(dga_url)
    assert result["abused_hosting_platform"] is True
    assert result["embedded_url_detected"] is True
    assert result["hostname_entropy"] >= 3.5
    assert "urgency" in result["keyword_categories"]
    assert "credential" in result["keyword_categories"]
    assert result["threat_score"] >= 35

    homograph = ti.analyze_threat_intelligence("https://p\u0430ypal.example/login")
    assert homograph["homograph_detected"] is True
    assert homograph["mixed_script_detected"] is True

    download = ti.analyze_threat_intelligence("https://example.com/update/client.exe")
    assert download["suspicious_download_extension"] is True


def test_openphish_local_feed_matching(monkeypatch):
    monkeypatch.setenv("OPENPHISH_ENABLED", "true")
    monkeypatch.setattr(
        ti,
        "_openphish_state",
        {
            "expires_at": ti.time.monotonic() + 300,
            "urls": {"https://phish.example/login"},
            "hosts": {"phish.example"},
            "available": True,
        },
    )

    def unexpected(*args, **kwargs):
        pytest.fail("OpenPhish match should stay local without extra HTTP calls")

    monkeypatch.setattr(ti.requests, "post", unexpected)
    monkeypatch.setattr(ti.requests, "get", unexpected)

    exact = ti.analyze_threat_intelligence("https://phish.example/login")
    assert exact["reputation_status"] == "confirmed_phishing"
    assert exact["phishing_match"] is True
    assert exact["threat_score"] == 100

    host_only = ti.analyze_threat_intelligence("https://phish.example/other")
    assert host_only["reputation_status"] == "unverified"
    assert host_only["phishing_match"] is False


def test_urlhaus_and_safe_browsing_opt_in_providers(monkeypatch):
    monkeypatch.setenv("URLHAUS_ENABLED", "true")
    monkeypatch.setenv("SAFE_BROWSING_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "dummy-key")

    def fake_post(endpoint, *args, **kwargs):
        if "urlhaus" in endpoint:
            return FakeResponse({"query_status": "no_results"})
        return FakeResponse({"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})

    monkeypatch.setattr(ti.requests, "post", fake_post)

    result = ti.analyze_threat_intelligence("https://example.com/login")
    assert result["reputation_status"] == "confirmed_phishing"
    assert result["provider"] == "GoogleSafeBrowsing"
    assert result["provider_results"]["URLhaus"]["reputation_status"] == "not_found"
    assert result["provider_results"]["GoogleSafeBrowsing"]["reputation_status"] == "confirmed_phishing"


def test_rdap_domain_age_opt_in(monkeypatch):
    from datetime import datetime, timedelta, timezone

    monkeypatch.setenv("RDAP_ENABLED", "true")
    now = datetime.now(timezone.utc)
    reg_date = (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_date = (now + timedelta(days=358)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def fake_get(endpoint, *args, **kwargs):
        assert "newdomain.example" in endpoint
        return FakeResponse({
            "events": [
                {"eventAction": "registration", "eventDate": reg_date},
                {"eventAction": "expiration", "eventDate": exp_date},
            ]
        })

    monkeypatch.setattr(ti.requests, "get", fake_get)

    result = ti.analyze_threat_intelligence("https://newdomain.example/path?secret=123")
    assert result["domain_age_info"]["checked"] is True
    assert result["domain_age_info"]["newly_registered_domain"] is True
    assert result["domain_age_info"]["age_of_domain_uci"] == -1


def test_local_worldwide_feed_matches_active_phishing_offline():
    result = ti.analyze_threat_intelligence("https://0000000000c0.x9xcax2a.workers.dev/")
    assert result["local_feed_entries"] > 100000
    assert result["local_feed_status"] == "confirmed_phishing"
    assert result["reputation_status"] == "confirmed_phishing"
    assert result["provider"] == "LocalWorldwideFeed"
    assert result["threat_score"] == 100

    benign = ti.analyze_threat_intelligence("https://google.com/")
    assert benign["local_feed_status"] == "not_found"
