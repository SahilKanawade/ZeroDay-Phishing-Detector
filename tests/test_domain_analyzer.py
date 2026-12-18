
import socket
from unittest.mock import patch

from backend.app.services.domain_analyzer import analyze_domain


def mock_dns_addresses(*addresses):
    return [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 80))
        for address in addresses
    ]


def test_valid_domain_returns_public_dns_information():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.return_value = mock_dns_addresses("93.184.216.34")

        result = analyze_domain("https://example.com")

    assert result["domain_exists"] is True
    assert result["dns_record"] is True
    assert result["dns_status"] == "resolved"
    assert result["ip_addresses"] == ["93.184.216.34"]
    assert result["ip_address_count"] == 1
    assert result["non_public_addresses_filtered"] is False


def test_private_ip_addresses_are_not_exposed():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.return_value = mock_dns_addresses(
            "10.0.0.5",
            "192.168.1.10",
            "172.16.0.1",
            "127.0.0.1",
            "169.254.1.1",
        )

        result = analyze_domain("https://internal.example")

    assert result["domain_exists"] is True
    assert result["dns_record"] is True
    assert result["dns_status"] == "resolved"
    assert result["ip_addresses"] == []
    assert result["ip_address_count"] == 0
    assert result["non_public_addresses_filtered"] is True


def test_mixed_public_and_private_addresses_expose_only_public():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.return_value = mock_dns_addresses(
            "93.184.216.34",
            "192.168.1.10",
            "127.0.0.1",
        )

        result = analyze_domain("https://example.com")

    assert result["dns_status"] == "resolved"
    assert result["ip_addresses"] == ["93.184.216.34"]
    assert result["ip_address_count"] == 1
    assert result["non_public_addresses_filtered"] is True


def test_temporary_dns_failure_returns_unknown():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.side_effect = socket.gaierror(
            socket.EAI_AGAIN,
            "Temporary DNS failure",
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
            "Name or service not known",
        )

        result = analyze_domain("https://nonexistent.invalid")

    assert result["domain_exists"] is False
    assert result["dns_record"] is False
    assert result["dns_status"] == "not_resolved"


def test_ip_address_domain_analysis():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        mock_dns.return_value = mock_dns_addresses("192.0.2.1")

        result = analyze_domain("http://192.0.2.1")

    assert isinstance(result, dict)
    assert result["dns_status"] == "resolved"
    assert result["ip_addresses"] == []
    assert result["non_public_addresses_filtered"] is True


def test_empty_url_returns_unknown_without_dns_lookup():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        result = analyze_domain("")

    mock_dns.assert_not_called()
    assert result["dns_status"] == "unknown"
    assert result["ip_addresses"] == []


def test_malformed_port_returns_unknown():
    with patch(
        "backend.app.services.domain_analyzer.socket.getaddrinfo"
    ) as mock_dns:
        result = analyze_domain("https://example.com:invalid")

    mock_dns.assert_not_called()
    assert result["dns_status"] == "unknown"
    assert result["ip_addresses"] == []
