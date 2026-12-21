
import socket
from unittest.mock import Mock

import pytest
import requests

from backend.app.services import html_analyzer


def make_response(
    status_code=200,
    content_type="text/html",
    body=b"<html><head><title>Test</title></head><body></body></html>",
    url="https://example.com",
):
    response = requests.Response()
    response.status_code = status_code
    response.url = url
    response.headers["Content-Type"] = content_type
    response._content = body
    response._content_consumed = True
    return response


def make_redirect(location, status_code=302):
    response = make_response(status_code=status_code)
    response.headers["Location"] = location
    return response


def mock_dns(monkeypatch):
    monkeypatch.setattr(
        html_analyzer,
        "resolve_public_addresses",
        lambda hostname, port: ["8.8.8.8"],
    )


def mock_session(monkeypatch, responses):
    """Legacy helper for tests that use a single mocked session."""
    session = Mock()
    session.get.side_effect = responses

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session,
    )
    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (True, None),
    )

    mock_dns(monkeypatch)
    return session


def mock_distinct_sessions(monkeypatch, responses):
    """Create a different mocked session for every redirect hop."""
    sessions = []

    def create_session():
        session = Mock()
        session.get.return_value = responses[len(sessions)]
        sessions.append(session)
        return session

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        create_session,
    )
    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (True, None),
    )

    mock_dns(monkeypatch)
    return sessions


# ==========================================================
# 1. DEFAULT RESULT
# ==========================================================

def test_default_result_is_not_analyzed():
    result = html_analyzer.create_default_result()

    assert result["page_reachable"] is False
    assert result["html_analyzed"] is False
    assert result["analysis_status"] == "not_analyzed"
    assert result["redirect_chain"] == []
    assert result["redirect_count"] == 0
    assert result["redirect_domain_changed"] is False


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
    ],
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
        ],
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
        ],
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
            "Name or service not known",
        )

    monkeypatch.setattr(
        html_analyzer.socket,
        "getaddrinfo",
        fail_dns,
    )

    valid, error = html_analyzer.validate_target_url(
        "https://example.com"
    )

    assert valid is False
    assert error == "Hostname could not be resolved"


def test_oversized_url_is_rejected():
    valid, error = html_analyzer.validate_target_url(
        "https://example.com/" + "a" * html_analyzer.MAX_URL_LENGTH
    )

    assert valid is False
    assert error == "URL exceeds maximum length"


def test_url_with_control_characters_is_rejected():
    valid, error = html_analyzer.validate_target_url(
        "https://example.com/\nadmin"
    )

    assert valid is False
    assert error == "URL contains control characters"


# ==========================================================
# 3. HTML ANALYSIS STATUS
# ==========================================================

def test_fetch_failure_returns_fetch_failed(monkeypatch):
    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: None,
    )

    result = html_analyzer.analyze_html("https://example.com")

    assert result["page_reachable"] is False
    assert result["html_analyzed"] is False
    assert result["analysis_status"] == "fetch_failed"


def test_non_html_response_is_not_analyzed(monkeypatch):
    response = make_response(content_type="application/pdf")

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com")

    assert result["page_reachable"] is True
    assert result["html_analyzed"] is False
    assert result["analysis_status"] == "not_html"


@pytest.mark.parametrize("status_code", [404, 403, 500])
def test_http_errors_are_not_analyzed(monkeypatch, status_code):
    response = make_response(status_code=status_code)

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com")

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
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com")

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


@pytest.mark.parametrize(
    ("response_url", "expected_verified"),
    [
        ("https://example.com", True),
        ("http://example.com", False),
    ],
)
def test_tls_evidence_uses_final_response_scheme(
    monkeypatch,
    response_url,
    expected_verified,
):
    response = make_response(url=response_url)

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com")

    assert result["tls_measured"] is True
    assert result["tls_verified"] is expected_verified


def test_failed_fetch_leaves_tls_evidence_unavailable(monkeypatch):
    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: None,
    )

    result = html_analyzer.analyze_html("https://example.com")

    assert result["tls_measured"] is False
    assert result["tls_verified"] is False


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
        lambda: session,
    )

    result = html_analyzer.fetch_webpage("http://127.0.0.1")

    assert result is None
    session.get.assert_not_called()
    session.close.assert_not_called()


def test_fetch_rejects_redirect_to_localhost(monkeypatch):
    session = Mock()
    session.get.return_value = make_redirect(
        "http://localhost/admin"
    )

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session,
    )
    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (
            False,
            "Local and internal hostnames are blocked",
        ) if "localhost" in url else (True, None),
    )

    mock_dns(monkeypatch)

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is None
    assert session.get.call_count == 1
    session.close.assert_called_once()


def test_fetch_rejects_redirect_to_private_dns_destination(monkeypatch):
    sessions = []
    validation_calls = []

    def validate(url):
        validation_calls.append(url)

        if "private.example" in url:
            return False, "Non-public network destinations are blocked"

        return True, None

    def create_session():
        session = Mock()
        session.get.return_value = make_redirect(
            "https://private.example/internal"
        )
        sessions.append(session)
        return session

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        create_session,
    )
    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        validate,
    )
    mock_dns(monkeypatch)

    result = html_analyzer.fetch_webpage("https://public.example")

    assert result is None
    assert len(sessions) == 1
    assert len(validation_calls) == 2
    assert "private.example" in validation_calls[1]
    sessions[0].get.assert_called_once()
    sessions[0].close.assert_called_once()


def test_fetch_rejects_oversized_content_length(monkeypatch):
    session = Mock()
    response = make_response()
    response.close = Mock(wraps=response.close)
    response.headers["Content-Length"] = str(
        html_analyzer.MAX_RESPONSE_BYTES + 1
    )
    session.get.return_value = response

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session,
    )
    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (True, None),
    )
    mock_dns(monkeypatch)

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is None
    response.close.assert_called_once()
    session.close.assert_called_once()


def test_fetch_rejects_invalid_content_length(monkeypatch):
    session = Mock()
    response = make_response()
    response.close = Mock(wraps=response.close)
    response.headers["Content-Length"] = "not-a-number"
    session.get.return_value = response

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session,
    )
    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (True, None),
    )
    mock_dns(monkeypatch)

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is None
    response.close.assert_called_once()
    session.close.assert_called_once()


def test_fetch_rejects_oversized_stream(monkeypatch):
    session = Mock()
    response = make_response()
    response.close = Mock(wraps=response.close)
    response.headers.pop("Content-Length", None)
    response.iter_content = lambda chunk_size: iter(
        [
            b"A" * 16384,
            b"B" * (html_analyzer.MAX_RESPONSE_BYTES + 1),
        ]
    )
    session.get.return_value = response

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session,
    )
    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (True, None),
    )
    mock_dns(monkeypatch)

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is None
    response.close.assert_called_once()
    session.close.assert_called_once()


# ==========================================================
# 5. REDIRECT CHAIN AND SESSION ISOLATION
# ==========================================================

def test_single_cross_domain_redirect_is_recorded(monkeypatch):
    responses = [
        make_redirect("https://destination.example/login"),
        make_response(url="https://destination.example/login"),
    ]

    sessions = mock_distinct_sessions(monkeypatch, responses)

    response = html_analyzer.fetch_webpage(
        "https://short.example/abc"
    )

    assert response is not None
    assert response._redirect_count == 1
    assert response._redirect_domain_changed is True
    assert response._redirect_hostnames == [
        "short.example",
        "destination.example",
    ]
    assert len(response._redirect_chain) == 2

    assert len(sessions) == 2

    for session in sessions:
        session.get.assert_called_once()
        session.close.assert_called_once()

    assert sessions[0] is not sessions[1]


def test_multiple_redirects_are_recorded(monkeypatch):
    responses = [
        make_redirect("https://second.example/path"),
        make_redirect("https://third.example/path"),
        make_response(url="https://third.example/path"),
    ]

    sessions = mock_distinct_sessions(monkeypatch, responses)

    response = html_analyzer.fetch_webpage(
        "https://first.example/start"
    )

    assert response is not None
    assert response._redirect_count == 2
    assert response._redirect_hostnames == [
        "first.example",
        "second.example",
        "third.example",
    ]
    assert len(response._redirect_chain) == 3
    assert len(sessions) == 3

    for session in sessions:
        session.get.assert_called_once()
        session.close.assert_called_once()

    assert len({id(session) for session in sessions}) == 3


def test_same_domain_redirect_is_not_domain_change(monkeypatch):
    responses = [
        make_redirect("https://example.com/new-path"),
        make_response(url="https://example.com/new-path"),
    ]

    sessions = mock_distinct_sessions(monkeypatch, responses)

    response = html_analyzer.fetch_webpage(
        "https://example.com/old-path"
    )

    assert response is not None
    assert response._redirect_count == 1
    assert response._redirect_domain_changed is False
    assert len(sessions) == 2


def test_redirect_loop_is_rejected(monkeypatch):
    responses = [
        make_redirect("https://example.com/second"),
        make_redirect("https://example.com/start"),
    ]

    sessions = mock_distinct_sessions(monkeypatch, responses)

    result = html_analyzer.fetch_webpage(
        "https://example.com/start"
    )

    assert result is None
    assert len(sessions) == 2

    for session in sessions:
        session.get.assert_called_once()
        session.close.assert_called_once()


def test_redirect_limit_is_enforced(monkeypatch):
    responses = [
        make_redirect(f"https://example.com/path{i}")
        for i in range(html_analyzer.MAX_REDIRECTS + 1)
    ]

    sessions = mock_distinct_sessions(monkeypatch, responses)

    result = html_analyzer.fetch_webpage(
        "https://example.com/start"
    )

    assert result is None
    assert len(sessions) == html_analyzer.MAX_REDIRECTS + 1

    for session in sessions:
        session.get.assert_called_once()
        session.close.assert_called_once()


def test_redirect_with_unsupported_scheme_is_rejected(monkeypatch):
    sessions = mock_distinct_sessions(
        monkeypatch,
        [make_redirect("file:///etc/passwd")],
    )

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is None
    assert len(sessions) == 1
    sessions[0].get.assert_called_once()
    sessions[0].close.assert_called_once()


def test_redirect_with_credentials_is_rejected(monkeypatch):
    session = Mock()
    session.get.return_value = make_redirect(
        "https://user:password@other.example/"
    )

    monkeypatch.setattr(
        html_analyzer.requests,
        "Session",
        lambda: session,
    )
    monkeypatch.setattr(
        html_analyzer,
        "validate_target_url",
        lambda url: (
            False,
            "URL credentials are not allowed",
        ) if "@" in url.split("//", 1)[-1].split("/", 1)[0]
        else (True, None),
    )
    mock_dns(monkeypatch)

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is None
    session.get.assert_called_once()
    session.close.assert_called_once()


# ==========================================================
# 6. REDIRECT SANITIZATION AND METADATA
# ==========================================================

def test_redirect_chain_query_values_are_redacted(monkeypatch):
    responses = [
        make_redirect(
            "https://destination.example/login?token=secret123"
        ),
        make_response(
            url="https://destination.example/login?token=secret123"
        ),
    ]

    mock_distinct_sessions(monkeypatch, responses)

    response = html_analyzer.fetch_webpage(
        "https://short.example/start?session=private456"
    )

    assert response is not None

    chain_text = str(response._redirect_chain)

    assert "secret123" not in chain_text
    assert "private456" not in chain_text
    assert "%5BREDACTED%5D" in chain_text


def test_sanitize_url_removes_credentials_and_query_values():
    safe = html_analyzer.sanitize_url(
        "https://user:password@example.com/login?token=secret#fragment"
    )

    assert "user" not in safe
    assert "password" not in safe
    assert "secret" not in safe
    assert "fragment" not in safe
    assert "[REDACTED]" in safe or "%5BREDACTED%5D" in safe


def test_redirect_metadata_is_exposed_by_analyze_html(monkeypatch):
    response = make_response()
    response.close = Mock(wraps=response.close)
    response._redirect_chain = [
        "https://short.example/start",
        "https://destination.example/login",
    ]
    response._redirect_count = 1
    response._redirect_hostnames = [
        "short.example",
        "destination.example",
    ]
    response._redirect_domain_changed = True
    response._redirect_chain_complete = True

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html(
        "https://short.example/start"
    )

    assert result["html_analyzed"] is True
    assert result["redirect_count"] == 1
    assert result["redirect_domain_changed"] is True
    assert result["redirect_chain_complete"] is True
    assert len(result["redirect_chain"]) == 2


# ==========================================================
# 7. URL CLASSIFICATION
# ==========================================================

def test_external_url_detection():
    assert html_analyzer.is_external_url(
        "https://other.example/page",
        "example.com",
    ) is True


def test_same_hostname_is_internal():
    assert html_analyzer.is_external_url(
        "https://example.com/page",
        "example.com",
    ) is False


def test_relative_url_is_not_external():
    assert html_analyzer.is_external_url(
        "/login",
        "example.com",
    ) is False


# ==========================================================
# 8. MALFORMED HTML RESOURCE URL REGRESSION TESTS
# ==========================================================

@pytest.mark.parametrize(
    "element",
    [
        '<img src="http://[invalid">',
        '<script src="http://[invalid"></script>',
        '<link rel="stylesheet" href="http://[invalid">',
        '<a href="http://[invalid">Malformed link</a>',
        '<form action="http://[invalid"></form>',
    ],
    ids=[
        "image-src",
        "script-src",
        "stylesheet-href",
        "anchor-href",
        "form-action",
    ],
)
def test_malformed_html_resource_urls_do_not_crash(
    monkeypatch,
    element,
):
    body = (
        "<html><head><title>Malformed URL Test</title></head>"
        f"<body>{element}</body></html>"
    ).encode("utf-8")

    response = make_response(body=body)

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com")

    assert result["page_reachable"] is True
    assert result["html_analyzed"] is True
    assert result["analysis_status"] == "analyzed"
    assert result["page_title"] == "Malformed URL Test"


def test_multiple_malformed_resource_urls_do_not_crash(monkeypatch):
    body = b"""
    <html>
        <head>
            <title>Multiple Malformed URLs</title>
            <script src="http://[invalid"></script>
            <link rel="stylesheet" href="http://[invalid">
        </head>
        <body>
            <img src="http://[invalid">
            <a href="http://[invalid">Bad link</a>
            <form action="http://[invalid"></form>
        </body>
    </html>
    """

    response = make_response(body=body)

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com")

    assert result["html_analyzed"] is True
    assert result["analysis_status"] == "analyzed"



# ==========================================================
# 10. TOTAL FETCH DEADLINE
# ==========================================================

def test_fetch_uses_remaining_total_deadline_for_request_timeout(monkeypatch):
    session = Mock()
    session.get.return_value = make_response()
    monkeypatch.setattr(html_analyzer, "create_pinned_session", lambda url: session)
    monkeypatch.setattr(html_analyzer, "validate_target_url", lambda url: (True, None))

    clock = iter([100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 100.0])
    monkeypatch.setattr(html_analyzer.time, "monotonic", lambda: next(clock))

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is not None
    assert session.get.call_args.kwargs["timeout"] == (4, 8)
    session.close.assert_called_once()


def test_fetch_stops_when_deadline_expires_before_request(monkeypatch):
    session = Mock()
    monkeypatch.setattr(html_analyzer, "create_pinned_session", lambda url: session)
    monkeypatch.setattr(html_analyzer, "validate_target_url", lambda url: (True, None))

    clock = iter([100.0, 100.0, 100.0, 121.0])
    monkeypatch.setattr(html_analyzer.time, "monotonic", lambda: next(clock))

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is None
    session.get.assert_not_called()
    session.close.assert_called_once()


def test_fetch_stops_when_deadline_expires_during_stream(monkeypatch):
    session = Mock()
    response = make_response()
    response.close = Mock(wraps=response.close)
    response.headers.pop("Content-Length", None)
    response.iter_content = lambda chunk_size: iter([b"first", b"second"])
    session.get.return_value = response

    monkeypatch.setattr(html_analyzer, "create_pinned_session", lambda url: session)
    monkeypatch.setattr(html_analyzer, "validate_target_url", lambda url: (True, None))

    # The deadline is valid through request creation, then expires before
    # the second streamed chunk is accepted.
    clock = iter([100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 121.0])
    monkeypatch.setattr(html_analyzer.time, "monotonic", lambda: next(clock))

    result = html_analyzer.fetch_webpage("https://example.com")

    assert result is None
    response.close.assert_called_once()
    session.close.assert_called_once()
