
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
    # Certificate verification is not performed by URL analysis.
    assert result["sslfinal_state"] == 0


def test_multiple_hostname_hyphens_are_detected():
    result = analyze_url(
        "https://secure-account-verify.example.com"
    )

    assert result["multiple_hyphens"] is True
    assert "multiple_hostname_hyphens" in result["risk_signals"]


def test_excessive_subdomains_are_detected():
    result = analyze_url(
        "https://a.b.c.d.example.com"
    )

    assert result["excessive_subdomains"] is True


def test_punycode_hostname_is_detected():
    result = analyze_url(
        "https://xn--e1afmkfd.example"
    )

    assert result["contains_punycode"] is True


def test_encoded_url_is_detected():
    result = analyze_url(
        "https://example.com/%2F%2F%2F%2Flogin"
    )

    assert result["encoded_sequence_count"] >= 4
    assert result["encoded_character_pattern"] is True


def test_redirect_like_query_parameters_are_detected():
    result = analyze_url(
        "https://example.com/?redirect=https://evil.test"
    )

    assert "redirect" in result["suspicious_query_parameters"]


def test_credential_related_path_is_detected():
    result = analyze_url(
        "https://example.com/account/verify/password"
    )

    assert "credential_related_path" in result["risk_signals"]


def test_nonstandard_port_is_detected():
    result = analyze_url(
        "https://example.com:8443/login"
    )

    assert "nonstandard_port" in result["risk_signals"]


def test_query_values_are_not_returned():
    result = analyze_url(
        "https://example.com/?token=secret123"
    )

    assert "secret123" not in str(result)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "https://",
        "https://example.com:invalid",
    ],
)
def test_invalid_urls_are_rejected(url):

    with pytest.raises(ValueError):
        analyze_url(url)


def test_url_length_limit():
    with pytest.raises(ValueError):
        normalize_url(
            "https://example.com/" + ("a" * 5000)
        )
