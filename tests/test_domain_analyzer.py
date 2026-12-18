
import socket
from unittest.mock import patch

from backend.app.services.domain_analyzer import analyze_domain


def test_valid_domain_returns_dns_information():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 80))
        ]

        result = analyze_domain("https://example.com")

    assert result["domain_exists"] is True
    assert result["dns_record"] is True
    assert result["dns_status"] == "resolved"
    assert "93.184.216.34" in result["ip_addresses"]


def test_temporary_dns_failure_returns_unknown():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.side_effect = socket.gaierror(
            socket.EAI_AGAIN,
            "Temporary DNS failure"
        )

        result = analyze_domain("https://example.com")

    assert result["domain_exists"] is None
    assert result["dns_record"] is None
    assert result["dns_status"] == "unknown"
    assert result["dns_error"] is not None


def test_nonexistent_domain_returns_not_resolved():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.side_effect = socket.gaierror(
            socket.EAI_NONAME,
            "Name or service not known"
        )

        result = analyze_domain("https://nonexistent.invalid")

    assert result["domain_exists"] is False
    assert result["dns_record"] is False
    assert result["dns_status"] == "not_resolved"


def test_ip_address_domain_analysis():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.return_value = [
            (2, 1, 6, "", ("192.0.2.1", 80))
        ]

        result = analyze_domain("http://192.0.2.1")

    assert isinstance(result, dict)
    assert result["dns_status"] == "resolved"
