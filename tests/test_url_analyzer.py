
from backend.app.services.url_analyzer import analyze_url


def test_https_url_is_analyzed():
    result = analyze_url("https://example.com")

    assert isinstance(result, dict)
    assert result["sslfinal_state"] in (-1, 0, 1)


def test_ip_address_url_is_detected():
    result = analyze_url("http://192.0.2.1/login")

    assert result["having_ip_address"] == -1


def test_at_symbol_is_detected():
    result = analyze_url("http://example.com@evil.test")

    assert result["having_at_symbol"] == -1


def test_url_shortener_is_detected():
    result = analyze_url("https://bit.ly/example")

    assert result["shortining_service"] == -1


def test_url_length_is_calculated():
    url = "https://example.com"
    result = analyze_url(url)

    assert result["url_length"] in (-1, 0, 1)
    assert result["url_length"] is not None


def test_missing_scheme_is_handled():
    result = analyze_url("example.com")

    assert isinstance(result, dict)
    assert "having_ip_address" in result
