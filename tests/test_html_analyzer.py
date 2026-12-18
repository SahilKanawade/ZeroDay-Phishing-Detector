
import socket
from unittest.mock import Mock

import pytest
import requests

from backend.app.services import html_analyzer


def make_response(
    status_code=200,
    content_type="text/html",
    body=b"<html><head><title>Test</title></head><body></body></html>",
    url="https://example.com"
):
    response = requests.Response()
    response.status_code = status_code
    response.url = url
    response.headers["Content-Type"] = content_type
    response._content = body
    response._content_consumed = True
    return response


# ==========================================================
# 1. DEFAULT RESULT
# ==========================================================

def test_default_result_is_not_analyzed():
    result = html_analyzer.create_default_result()

    assert result["page_reachable"] is False
    assert result["html_analyzed"] is False
    assert result["analysis_status"] == "not_analyzed"


# ==========================================================
# 2. URL VALIDATION
# ==========================================================

@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1",
        "http://localhost",
        "http://admin.localhost",
        "http://10.0.0.1",
        "http://192.168.1.1",
        "http://169.254.169.254",
        "http://[::1]",
        "ftp://example.com",
        "http://user:password@example.com",
        "http://example.com:8080",
    ]
)
def test_unsafe_urls_are_rejected(url):
    valid, error = html_analyzer.validate_target_url(url)

    assert valid is False
    assert error is not None


def test_public_hostname_is_allowed(monkeypatch):
    monkeypatch.setattr(
        html_analyzer.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 443),
            )
        ]
    )

    valid, error = html_analyzer.validate_target_url(
        "https://example.com"
    )

    assert valid is True
    assert error is None


def test_hostname_with_private_dns_result_is_rejected(monkeypatch):
    monkeypatch.setattr(
        html_analyzer.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 443),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.168.1.10", 443),
            ),
        ]
    )

    valid, error = html_analyzer.validate_target_url(
        "https://example.com"
    )

    assert valid is False
    assert error is not None


def test_unresolvable_hostname_is_rejected(monkeypatch):
    def fail_dns(*args, **kwargs):
        raise socket.gaierror(
            socket.EAI_NONAME,
            "Name or service not known"
        )

    monkeypatch.setattr(
        html_analyzer.socket,
        "getaddrinfo",
        fail_dns
    )

    valid, error = html_analyzer.validate_target_url(
        "https://example.com"
    )

    assert valid is False
    assert error == "Hostname could not be resolved"


# ==========================================================
# 3. HTML ANALYSIS STATUS
# ==========================================================

def test_fetch_failure_returns_fetch_failed(monkeypatch):
    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: None
    )

    result = html_analyzer.analyze_html(
        "https://example.com"
    )

    assert result["page_reachable"] is False
    assert result["html_analyzed"] is False
    assert result["analysis_status"] == "fetch_failed"


def test_non_html_response_is_not_analyzed(monkeypatch):
    response = make_response(
        content_type="application/pdf"
    )

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response
    )

    result = html_analyzer.analyze_html(
        "https://example.com"
    )

    assert result["page_reachable"] is True
    assert result["html_analyzed"] is False
    assert result["analysis_status"] == "not_html"


@pytest.mark.parametrize("status_code", [404, 403, 500])
def test_http_errors_are_not_analyzed(monkeypatch, status_code):
    response = make_response(status_code=status_code)

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response
    )

    result = html_analyzer.analyze_html(
        "https://example.com"
    )

    assert result["page_reachable"] is True
    assert result["html_analyzed"] is False
    assert result["analysis_status"] == "http_error"
    assert result["status_code"] == status_code


def test_successful_html_is_analyzed(monkeypatch):
    body = b"""
    <html>
        <head>
            <title>Example Login</title>
            <link rel="icon" href="/favicon.ico">
        </head>
        <body>
            <form action="https://other.example/login">
                <input type="password">
            </form>
            <a href="https://other.example">External</a>
            <iframe src="https://other.example/frame"></iframe>
        </body>
    </html>
    """

    response = make_response(body=body)

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response
    )

    result = html_analyzer.analyze_html(
        "https://example.com"
    )

    assert result["page_reachable"] is True
    assert result["html_analyzed"] is True
    assert result["analysis_status"] == "analyzed"

    assert result["page_title"] == "Example Login"
    assert result["forms"] == 1
    assert result["password_inputs"] == 1
    assert result["external_form_actions"] == 1
    assert result["external_links"] == 1
    assert result["iframe_count"] == 1
    assert result["favicon_present"] is True


# ==========================================================
# 4. SAFE FETCHING
# ==========================================================

def test_fetch_rejects_empty_input():
    assert html_analyzer.fetch_webpage("") is None
    assert html_analyzer.fetch_webpage("   ") is None
    assert html_analyzer.fetch_webpage(None) is None


def test_fetch_rejects_unsafe_destination(monkeypatch):
    session = Mock()

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session
    )

    result = html_analyzer.fetch_webpage(
        "http://127.0.0.1"
    )

    assert result is None
    session.get.assert_not_called()
    session.close.assert_called_once()


def test_fetch_rejects_redirect_to_localhost(monkeypatch):
    session = Mock()

    redirect_response = make_response(
        status_code=302,
        url="https://example.com"
    )
    redirect_response.headers["Location"] = (
        "http://localhost/admin"
    )

    session.get.return_value = redirect_response

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session
    )

    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (
            False,
            "Local and internal hostnames are blocked"
        ) if "localhost" in url else (True, None)
    )

    result = html_analyzer.fetch_webpage(
        "https://example.com"
    )

    assert result is None
    assert session.get.call_count == 1
    session.close.assert_called_once()


def test_fetch_rejects_oversized_content_length(monkeypatch):
    session = Mock()

    response = make_response()
    response.headers["Content-Length"] = str(
        html_analyzer.MAX_RESPONSE_BYTES + 1
    )

    session.get.return_value = response

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session
    )

    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (True, None)
    )

    result = html_analyzer.fetch_webpage(
        "https://example.com"
    )

    assert result is None
    session.close.assert_called_once()


def test_fetch_rejects_oversized_stream(monkeypatch):
    session = Mock()

    response = make_response()
    response.headers.pop("Content-Length", None)

    response.iter_content = lambda chunk_size: iter(
        [
            b"A" * 16384,
            b"B" * (html_analyzer.MAX_RESPONSE_BYTES + 1)
        ]
    )

    session.get.return_value = response

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session
    )

    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (True, None)
    )

    result = html_analyzer.fetch_webpage(
        "https://example.com"
    )

    assert result is None
    session.close.assert_called_once()


# ==========================================================
# 5. URL CLASSIFICATION
# ==========================================================

def test_external_url_detection():
    assert html_analyzer.is_external_url(
        "https://other.example/page",
        "example.com"
    ) is True


def test_same_hostname_is_internal():
    assert html_analyzer.is_external_url(
        "https://example.com/page",
        "example.com"
    ) is False


def test_relative_url_is_not_external():
    assert html_analyzer.is_external_url(
        "/login",
        "example.com"
    ) is False
