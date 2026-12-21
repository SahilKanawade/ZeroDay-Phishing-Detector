
from types import SimpleNamespace

import pytest

from backend.app.services import html_analyzer
from backend.app.services.feature_fusion import build_model_features


def make_response(body, url="https://example.com/"):
    return SimpleNamespace(
        status_code=200,
        url=url,
        headers={"Content-Type": "text/html; charset=utf-8"},
        text=body,
        _redirect_chain=[],
        _redirect_count=0,
        _redirect_hostnames=[],
        _redirect_domain_changed=False,
        _redirect_chain_complete=True,
    )


@pytest.mark.parametrize(
    ("icon_href", "expected_external", "expected_feature"),
    [
        ("/favicon.ico", False, 1),
        ("https://example.com/favicon.ico", False, 1),
        ("https://cdn.example.org/favicon.ico", True, -1),
        ("//cdn.example.org/favicon.ico", True, -1),
    ],
)
def test_favicon_origin_is_measured(
    monkeypatch,
    icon_href,
    expected_external,
    expected_feature,
):
    body = f"""
    <html>
        <head>
            <link rel="icon" href="{icon_href}">
        </head>
        <body></body>
    </html>
    """

    response = make_response(body)

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com/")

    assert result["favicon_present"] is True
    assert result["favicon_measured"] is True
    assert result["favicon_external"] is expected_external

    features = build_model_features(
        {
            "normalized_url": "https://example.com/",
        },
        {},
        result,
    )

    assert features["favicon"] == expected_feature


def test_missing_favicon_is_not_assumed_internal(monkeypatch):
    response = make_response(
        "<html><head></head><body></body></html>"
    )

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com/")

    assert result["favicon_present"] is False
    assert result["favicon_measured"] is False

    features = build_model_features({}, {}, result)

    assert features["favicon"] == 0


def test_favicon_without_href_is_unmeasured(monkeypatch):
    response = make_response(
        '<html><head><link rel="icon"></head><body></body></html>'
    )

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    result = html_analyzer.analyze_html("https://example.com/")

    assert result["favicon_present"] is True
    assert result["favicon_measured"] is False

    features = build_model_features({}, {}, result)

    assert features["favicon"] == 0


def test_legacy_favicon_result_remains_compatible():
    features = build_model_features(
        {},
        {},
        {
            "page_reachable": True,
            "html_analyzed": True,
            "favicon_present": True,
        },
    )

    assert features["favicon"] == 1


@pytest.mark.parametrize(
    "external",
    [True, False],
)
def test_measured_favicon_origin_controls_feature(external):
    features = build_model_features(
        {},
        {},
        {
            "page_reachable": True,
            "html_analyzed": True,
            "favicon_present": True,
            "favicon_measured": True,
            "favicon_external": external,
        },
    )

    assert features["favicon"] == (-1 if external else 1)


def test_invalid_favicon_measurement_is_neutral():
    features = build_model_features(
        {},
        {},
        {
            "page_reachable": True,
            "html_analyzed": True,
            "favicon_measured": True,
            "favicon_external": "yes",
        },
    )

    assert features["favicon"] == 0
