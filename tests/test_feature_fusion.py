
import pytest

from backend.app.services.feature_fusion import build_model_features


EXPECTED_FEATURES = {
    "having_ip_address",
    "url_length",
    "shortining_service",
    "having_at_symbol",
    "double_slash_redirecting",
    "prefix_suffix",
    "having_sub_domain",
    "sslfinal_state",
    "domain_registration_length",
    "favicon",
    "port",
    "https_token",
    "request_url",
    "url_of_anchor",
    "links_in_tags",
    "sfh",
    "submitting_to_email",
    "abnormal_url",
    "redirect",
    "on_mouseover",
    "rightclick",
    "popupwindow",
    "iframe",
    "age_of_domain",
    "dnsrecord",
    "web_traffic",
    "page_rank",
    "google_index",
    "links_pointing_to_page",
    "statistical_report",
}

HTML_FEATURE_NAMES = [
    "favicon",
    "request_url",
    "url_of_anchor",
    "links_in_tags",
    "sfh",
    "submitting_to_email",
    "redirect",
    "on_mouseover",
    "rightclick",
    "popupwindow",
    "iframe",
]


@pytest.fixture
def sample_url_features():
    return {
        "having_ip_address": -1,
        "url_length": 1,
        "shortining_service": -1,
        "having_at_symbol": -1,
        "double_slash_redirecting": 1,
        "prefix_suffix": -1,
        "having_sub_domain": 0,
        "sslfinal_state": 1,
        "port": -1,
        "https_token": 1,
        "abnormal_url": -1,
        "normalized_url": "https://example.com",
    }


@pytest.fixture
def sample_domain_features():
    return {
        "dns_record": True,
    }


@pytest.fixture
def analyzed_html_features():
    return {
        "page_reachable": True,
        "html_analyzed": True,
        "favicon_present": True,
        "request_url_external_percentage": 10,
        "anchor_external_percentage": 50,
        "links_in_tags_external_percentage": 90,
        "external_form_actions": 1,
        "email_form_actions": 0,
        "forms": 2,
        "final_url": "https://example.com",
        "tls_measured": True,
        "tls_verified": True,
        "onmouseover_present": True,
        "rightclick_blocking": False,
        "popup_behavior": True,
        "iframe_count": 1,
    }


def test_returns_exactly_30_model_features(
    sample_url_features,
    sample_domain_features,
    analyzed_html_features,
):
    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        analyzed_html_features,
    )

    assert len(result) == 30
    assert set(result) == EXPECTED_FEATURES


@pytest.mark.parametrize(
    "html_features",
    [
        {"page_reachable": False, "html_analyzed": False},
        {"page_reachable": True, "html_analyzed": False},
    ],
)
def test_unavailable_html_features_are_neutral(
    sample_url_features,
    sample_domain_features,
    html_features,
):
    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    for name in HTML_FEATURE_NAMES:
        assert result[name] == 0


def test_analyzed_html_features_are_mapped_correctly(
    sample_url_features,
    sample_domain_features,
    analyzed_html_features,
):
    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        analyzed_html_features,
    )

    assert result["favicon"] == 1
    assert result["request_url"] == 1
    assert result["url_of_anchor"] == 0
    assert result["links_in_tags"] == -1
    assert result["sfh"] == -1
    assert result["submitting_to_email"] == 1
    assert result["redirect"] == 0
    assert result["on_mouseover"] == -1
    assert result["rightclick"] == 1
    assert result["popupwindow"] == -1
    assert result["iframe"] == -1


def test_dns_unknown_is_neutral(
    sample_url_features,
    analyzed_html_features,
):
    result = build_model_features(
        sample_url_features,
        {"dns_record": None},
        analyzed_html_features,
    )

    assert result["dnsrecord"] == 0


def test_dns_failure_is_negative(
    sample_url_features,
    analyzed_html_features,
):
    result = build_model_features(
        sample_url_features,
        {"dns_record": False},
        analyzed_html_features,
    )

    assert result["dnsrecord"] == -1


def test_dns_success_is_positive(
    sample_url_features,
    analyzed_html_features,
):
    result = build_model_features(
        sample_url_features,
        {"dns_record": True},
        analyzed_html_features,
    )

    assert result["dnsrecord"] == 1


def test_legacy_html_result_remains_compatible(
    sample_url_features,
    sample_domain_features,
):
    legacy_html_features = {
        "page_reachable": True,
        "favicon_present": True,
        "request_url_external_percentage": 10,
        "anchor_external_percentage": 10,
        "links_in_tags_external_percentage": 10,
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        legacy_html_features,
    )

    assert result["favicon"] == 1
    assert result["request_url"] == 1
    assert result["url_of_anchor"] == 1
    assert result["links_in_tags"] == 1
    # Legacy HTML data has no TLS verification evidence.
    assert result["sslfinal_state"] == 0


def test_verified_https_sets_positive_ssl_state(
    sample_url_features,
    sample_domain_features,
):
    html_features = {
        "page_reachable": True,
        "html_analyzed": True,
        "final_url": "https://example.com",
        "tls_measured": True,
        "tls_verified": True,
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    assert result["sslfinal_state"] == 1


def test_unverified_https_is_neutral(
    sample_url_features,
    sample_domain_features,
):
    html_features = {
        "page_reachable": True,
        "html_analyzed": True,
        "final_url": "https://example.com",
        "tls_measured": True,
        "tls_verified": False,
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    assert result["sslfinal_state"] == 0


def test_http_response_sets_neutral_ssl_state(
    sample_url_features,
    sample_domain_features,
):
    html_features = {
        "page_reachable": True,
        "html_analyzed": True,
        "final_url": "http://example.com",
        "tls_measured": True,
        "tls_verified": False,
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    assert result["sslfinal_state"] == 0


def test_https_redirect_to_http_uses_final_scheme(
    sample_url_features,
    sample_domain_features,
):
    html_features = {
        "page_reachable": True,
        "html_analyzed": True,
        "final_url": "http://example.com",
        "tls_measured": True,
        "tls_verified": False,
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    assert result["sslfinal_state"] == 0


def test_https_without_tls_measurement_is_neutral(
    sample_url_features,
    sample_domain_features,
):
    html_features = {
        "page_reachable": False,
        "html_analyzed": False,
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    assert result["sslfinal_state"] == 0


def test_explicit_unmeasured_percentages_are_neutral(
    sample_url_features,
    sample_domain_features,
):
    html_features = {
        "page_reachable": True,
        "html_analyzed": True,
        "request_url_external_percentage": 0,
        "anchor_external_percentage": 0,
        "links_in_tags_external_percentage": 0,
        "resources_measured": False,
        "anchors_measured": False,
        "tagged_resources_measured": False,
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    assert result["request_url"] == 0
    assert result["url_of_anchor"] == 0
    assert result["links_in_tags"] == 0


def test_missing_html_measurements_are_neutral(
    sample_url_features,
    sample_domain_features,
):
    html_features = {
        "page_reachable": True,
        "html_analyzed": True,
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    for name in HTML_FEATURE_NAMES:
        assert result[name] == 0


def test_invalid_percentages_are_neutral(
    sample_url_features,
    sample_domain_features,
):
    html_features = {
        "page_reachable": True,
        "html_analyzed": True,
        "request_url_external_percentage": 150,
        "anchor_external_percentage": -10,
        "links_in_tags_external_percentage": float("nan"),
    }

    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        html_features,
    )

    assert result["request_url"] == 0
    assert result["url_of_anchor"] == 0
    assert result["links_in_tags"] == 0


def test_external_intelligence_features_are_neutral(
    sample_url_features,
    sample_domain_features,
    analyzed_html_features,
):
    result = build_model_features(
        sample_url_features,
        sample_domain_features,
        analyzed_html_features,
    )

    unavailable_features = [
        "domain_registration_length",
        "age_of_domain",
        "web_traffic",
        "page_rank",
        "google_index",
        "links_pointing_to_page",
        "statistical_report",
    ]

    for name in unavailable_features:
        assert result[name] == 0
