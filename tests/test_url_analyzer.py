
import pytest

from backend.app.services.url_analyzer import (
    analyze_url,
    normalize_url,
)


def test_https_url_without_certificate_evidence_is_neutral():
    result = analyze_url("https://example.com")
    assert isinstance(result, dict)
    assert result["sslfinal_state"] == 0


def test_http_url_has_neutral_ssl_state():
    result = analyze_url("http://example.com")
    assert result["sslfinal_state"] == 0


def test_ip_address_url_is_detected():
    result = analyze_url("http://192.0.2.1/login")
    assert result["having_ip_address"] == -1
    assert "ip_address_host" in result["risk_signals"]


def test_at_symbol_is_detected():
    result = analyze_url("http://example.com@evil.test")
    assert result["having_at_symbol"] == -1
    assert result["hostname_length"] == len("evil.test")


def test_url_shortener_is_detected():
    result = analyze_url("https://bit.ly/example")
    assert result["shortining_service"] == -1
    assert result["is_url_shortener"] is True


def test_shortener_subdomain_is_detected():
    result = analyze_url("https://sub.tinyurl.com/example")
    assert result["is_url_shortener"] is True


def test_normal_domain_is_not_shortener():
    result = analyze_url("https://example.com")
    assert result["is_url_shortener"] is False


def test_url_length_is_calculated():
    result = analyze_url("https://example.com")
    assert result["url_length"] in (-1, 0, 1)
    assert result["url_length"] is not None


def test_missing_scheme_defaults_to_https():
    result = analyze_url("example.com")
    assert result["normalized_url"] == "https://example.com"
    assert result["sslfinal_state"] == 0


def test_multiple_hostname_hyphens_are_detected():
    result = analyze_url("https://secure-account-verify.example.com")
    assert result["multiple_hyphens"] is True
    assert "multiple_hostname_hyphens" in result["risk_signals"]


def test_excessive_subdomains_are_detected():
    result = analyze_url("https://a.b.c.d.example.com")
    assert result["excessive_subdomains"] is True


def test_punycode_hostname_is_detected():
    result = analyze_url("https://xn--e1afmkfd.example")
    assert result["contains_punycode"] is True


def test_encoded_url_is_detected():
    result = analyze_url("https://example.com/%2F%2F%2F%2Flogin")
    assert result["encoded_sequence_count"] >= 4
    assert result["encoded_character_pattern"] is True


def test_redirect_like_query_parameters_are_detected():
    result = analyze_url("https://example.com/?redirect=https://evil.test")
    assert "redirect" in result["suspicious_query_parameters"]


def test_credential_related_path_is_detected():
    result = analyze_url("https://example.com/account/verify/password")
    assert "credential_related_path" in result["risk_signals"]


def test_nonstandard_port_is_detected():
    result = analyze_url("https://example.com:8443/login")
    assert "nonstandard_port" in result["risk_signals"]


def test_query_values_are_not_returned():
    result = analyze_url("https://example.com/?token=secret123")
    assert "secret123" not in str(result)


@pytest.mark.parametrize(
    "url",
    ["", "   ", "https://", "https://example.com:invalid"],
)
def test_invalid_urls_are_rejected(url):
    with pytest.raises(ValueError):
        analyze_url(url)


def test_url_length_limit():
    with pytest.raises(ValueError):
        normalize_url("https://example.com/" + ("a" * 5000))


# Brand impersonation regression tests.

@pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com",
        "https://google.com",
        "https://secure.paypal.com",
        "https://www.microsoft.com",
    ],
)
def test_official_brand_domains_are_not_flagged(url):
    result = analyze_url(url)
    assert result["brand_impersonation"] is False
    assert result["brand_typosquatting"] is False


def test_google_digit_substitution_is_detected():
    result = analyze_url("https://g00gle.example")
    assert result["brand_typosquatting"] is True
    assert "google" in result["brand_matches"]
    assert "brand_typosquatting" in result["risk_signals"]


def test_paypal_digit_substitution_remains_detected():
    result = analyze_url("https://paypa1.example")
    assert result["brand_typosquatting"] is True
    assert "paypal" in result["brand_matches"]


def test_brand_token_in_deceptive_hostname_is_detected():
    result = analyze_url("https://paypal.com.attacker.example")
    assert result["brand_impersonation"] is True
    assert "paypal" in result["brand_matches"]
    assert "brand_impersonation" in result["risk_signals"]


def test_unrelated_domain_is_not_brand_impersonation():
    result = analyze_url("https://example.com")
    assert result["brand_impersonation"] is False
    assert result["brand_typosquatting"] is False
    assert result["brand_matches"] == []


def test_brand_detection_does_not_use_url_path_as_evidence():
    result = analyze_url("https://example.com/google/paypal/login")
    assert result["brand_impersonation"] is False
    assert result["brand_typosquatting"] is False


def test_brand_detection_returns_structured_details():
    result = analyze_url("https://g00gle.example")
    assert isinstance(result["brand_impersonation_details"], list)
    assert result["brand_impersonation_details"]


def test_uci_port_encoding_matches_dataset_convention():
    assert analyze_url("https://example.com")["port"] == 1
    assert analyze_url("https://example.com:443")["port"] == 1
    assert analyze_url("http://example.com:80")["port"] == 1
    assert analyze_url("https://example.com:8443")["port"] == -1


@pytest.mark.parametrize(
    "bad_url",
    ["ftp://example.com", "file:///etc/passwd", "javascript:alert(1)", "data:text/html,hi"],
)
def test_non_http_schemes_are_rejected(bad_url):
    with pytest.raises(ValueError):
        analyze_url(bad_url)


@pytest.mark.parametrize(
    "legit_url",
    [
        "https://www.amazon.in",
        "https://www.google.co.in",
        "https://www.usa.gov",
        "https://www.gov.uk",
        "https://pineapple.example",
        "https://purchase.example",
        "https://steamboat.example",
    ],
)
def test_regional_gov_and_common_words_are_not_false_positives(legit_url):
    result = analyze_url(legit_url)
    assert result["brand_impersonation"] is False


def test_india_gov_lookalike_and_hyphenated_brand_are_detected():
    assert analyze_url("https://india-gov.example")["brand_impersonation"] is True
    assert analyze_url("https://paypal-login.example")["brand_impersonation"] is True


def test_sanitize_url_strips_credentials():
    from backend.app.services.url_analyzer import sanitize_url

    sanitized = sanitize_url("https://user:secret@example.com/path?tok=val#frag")
    assert "user" not in sanitized
    assert "secret" not in sanitized
    assert "val" not in sanitized
    assert "frag" not in sanitized
