
import math
from urllib.parse import urlsplit


MODEL_FEATURE_NAMES = [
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
]

URL_FEATURE_NAMES = [
    "having_ip_address",
    "url_length",
    "shortining_service",
    "having_at_symbol",
    "double_slash_redirecting",
    "prefix_suffix",
    "having_sub_domain",
    "port",
    "https_token",
    "abnormal_url",
]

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

EXTERNAL_FEATURE_NAMES = [
    "domain_registration_length",
    "age_of_domain",
    "web_traffic",
    "page_rank",
    "google_index",
    "links_pointing_to_page",
    "statistical_report",
]


def _is_valid_number(value):
    """Return True only for finite numeric measurements."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _measurement_available(html_features, value_key, status_key):
    """
    Explicit measurement metadata takes priority.

    Older analyzer results remain compatible: a present,
    finite numeric measurement is treated as measured.
    """
    if status_key in html_features:
        return html_features.get(status_key) is True

    return _is_valid_number(html_features.get(value_key))


def _percentage_feature(
    html_features,
    value_key,
    status_key,
    low_threshold,
    high_threshold,
):
    """Convert a measured external percentage to the UCI scale."""
    if not _measurement_available(
        html_features,
        value_key,
        status_key,
    ):
        return 0

    percentage = html_features.get(value_key)

    if not _is_valid_number(percentage):
        return 0

    if not 0 <= percentage <= 100:
        return 0

    if percentage <= low_threshold:
        return 1

    if percentage <= high_threshold:
        return 0

    return -1


def _boolean_feature(html_features, key, suspicious_value):
    """Map a measured boolean to the UCI feature scale."""
    if key not in html_features:
        return 0

    value = html_features.get(key)

    if not isinstance(value, bool):
        return 0

    return suspicious_value if value else -suspicious_value


def _favicon_feature(html_features):
    """
    Map favicon origin to the UCI feature scale.

    New analyzer results:
      -1 = favicon hosted on another hostname
       1 = favicon hosted on the page hostname
       0 = favicon origin unavailable

    Legacy results containing only favicon_present retain their
    previous behavior for backward compatibility.
    """
    if "favicon_measured" in html_features:
        if html_features.get("favicon_measured") is not True:
            return 0

        external = html_features.get("favicon_external")

        if not isinstance(external, bool):
            return 0

        return -1 if external else 1

    return _boolean_feature(
        html_features,
        "favicon_present",
        1,
    )


def _count_feature(html_features, key, suspicious_when_positive=True):
    """Map a measured non-negative count to the UCI feature scale."""
    if key not in html_features:
        return 0

    value = html_features.get(key)

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
    ):
        return 0

    if value > 0:
        return -1 if suspicious_when_positive else 1

    return 1 if suspicious_when_positive else -1


def build_model_features(
    url_features,
    domain_features,
    html_features,
):
    """
    Build the exact 30-feature vector expected by the existing model.

    Missing or invalid measurements are represented by 0.
    This avoids converting unavailable evidence into clean evidence.
    """

    url_features = url_features or {}
    domain_features = domain_features or {}
    html_features = html_features or {}

    features = {}

    # ==========================================================
    # 1. URL FEATURES
    # ==========================================================

    url_feature_names = [
        "having_ip_address",
        "url_length",
        "shortining_service",
        "having_at_symbol",
        "double_slash_redirecting",
        "prefix_suffix",
        "having_sub_domain",
        "sslfinal_state",
        "port",
        "https_token",
        "abnormal_url",
    ]

    for name in url_feature_names:
        value = url_features.get(name, 0)
        features[name] = value if _is_valid_number(value) else 0

    # SSL state must be based on transport evidence, not merely
    # the presence of "https" in the submitted URL.
    original_url = url_features.get("normalized_url")
    final_url = html_features.get("final_url")

    ssl_url = (
        final_url
        if html_features.get("tls_measured") is True
        and isinstance(final_url, str)
        and final_url
        else original_url
    )

    try:
        ssl_scheme = urlsplit(ssl_url).scheme.lower()
    except (TypeError, ValueError):
        ssl_scheme = ""

    if ssl_scheme == "http":
        features["sslfinal_state"] = 0
    elif ssl_scheme == "https":
        features["sslfinal_state"] = (
            1
            if (
                html_features.get("tls_measured") is True
                and html_features.get("tls_verified") is True
            )
            else 0
        )
    else:
        features["sslfinal_state"] = 0

    # ==========================================================
    # 2. DNS FEATURE
    # ==========================================================

    dns_record = domain_features.get("dns_record")

    if dns_record is True:
        features["dnsrecord"] = 1
    elif dns_record is False:
        features["dnsrecord"] = -1
    else:
        features["dnsrecord"] = 0

    # ==========================================================
    # 3. HTML AVAILABILITY
    # ==========================================================

    page_reachable = html_features.get("page_reachable", False)

    html_analyzed = html_features.get(
        "html_analyzed",
        page_reachable,
    )

    html_available = (
        page_reachable is True
        and html_analyzed is True
    )

    # ==========================================================
    # 4. HTML FEATURES
    # ==========================================================

    if not html_available:

        for name in HTML_FEATURE_NAMES:
            features[name] = 0

    else:

        features["favicon"] = _favicon_feature(html_features)

        features["request_url"] = _percentage_feature(
            html_features,
            "request_url_external_percentage",
            "resources_measured",
            22,
            61,
        )

        features["url_of_anchor"] = _percentage_feature(
            html_features,
            "anchor_external_percentage",
            "anchors_measured",
            31,
            67,
        )

        features["links_in_tags"] = _percentage_feature(
            html_features,
            "links_in_tags_external_percentage",
            "tagged_resources_measured",
            17,
            81,
        )

        external_forms = html_features.get("external_form_actions")
        total_forms = html_features.get("forms")

        if (
            isinstance(external_forms, int)
            and not isinstance(external_forms, bool)
            and external_forms >= 0
            and isinstance(total_forms, int)
            and not isinstance(total_forms, bool)
            and total_forms >= 0
            and external_forms <= total_forms
        ):
            if external_forms > 0:
                features["sfh"] = -1
            elif total_forms > 0:
                features["sfh"] = 1
            else:
                features["sfh"] = 0
        else:
            features["sfh"] = 0

        email_forms = html_features.get("email_form_actions")

        if (
            isinstance(email_forms, int)
            and not isinstance(email_forms, bool)
            and email_forms >= 0
        ):
            features["submitting_to_email"] = (
                -1 if email_forms > 0 else 1
            )
        else:
            features["submitting_to_email"] = 0

        original_url = url_features.get("normalized_url")
        final_url = html_features.get("final_url")

        if (
            isinstance(original_url, str)
            and original_url
            and isinstance(final_url, str)
            and final_url
        ):
            features["redirect"] = (
                1
                if original_url.rstrip("/") != final_url.rstrip("/")
                else 0
            )
        else:
            features["redirect"] = 0

        features["on_mouseover"] = _boolean_feature(
            html_features,
            "onmouseover_present",
            -1,
        )

        features["rightclick"] = _boolean_feature(
            html_features,
            "rightclick_blocking",
            -1,
        )

        features["popupwindow"] = _boolean_feature(
            html_features,
            "popup_behavior",
            -1,
        )

        features["iframe"] = _count_feature(
            html_features,
            "iframe_count",
            suspicious_when_positive=True,
        )

    # ==========================================================
    # 5. EXTERNAL INTELLIGENCE FEATURES
    # ==========================================================

    # These require independent reputation or registration sources.
    # Do not fabricate values from local heuristics.

    for name in EXTERNAL_FEATURE_NAMES:
        features[name] = 0

    return features


def _valid_nonnegative_count(value):
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= 0
    )


def _valid_percentage(value):
    return _is_valid_number(value) and 0 <= value <= 100


def _percentage_is_measured(html_features, value_key, status_key):
    if status_key in html_features:
        explicitly_measured = html_features.get(status_key) is True
    else:
        explicitly_measured = True

    return (
        explicitly_measured
        and _valid_percentage(html_features.get(value_key))
    )


def build_model_feature_coverage(
    url_features,
    domain_features,
    html_features,
):
    """
    Report actual evidence coverage separately from the model vector.

    A neutral placeholder value of 0 is not automatically considered
    measured. The result does not alter or replace model features.
    """

    url_features = url_features if isinstance(url_features, dict) else {}
    domain_features = (
        domain_features if isinstance(domain_features, dict) else {}
    )
    html_features = html_features if isinstance(html_features, dict) else {}

    measured = set()

    # Ten URL-derived features are calculated directly from the URL.
    for name in URL_FEATURE_NAMES:
        if _is_valid_number(url_features.get(name)):
            measured.add(name)

    # TLS state is only measured when transport metadata is available.
    final_url = html_features.get("final_url")

    try:
        final_scheme = urlsplit(final_url).scheme.lower()
    except (TypeError, ValueError):
        final_scheme = ""

    if (
        html_features.get("tls_measured") is True
        and isinstance(html_features.get("tls_verified"), bool)
        and final_scheme in {"http", "https"}
    ):
        measured.add("sslfinal_state")

    # DNS is measured only when a boolean result exists.
    if isinstance(domain_features.get("dns_record"), bool):
        measured.add("dnsrecord")

    html_available = (
        html_features.get("page_reachable") is True
        and html_features.get("html_analyzed") is True
    )

    if html_available:

        if (
            html_features.get("favicon_measured") is True
            and isinstance(html_features.get("favicon_external"), bool)
        ):
            measured.add("favicon")
        elif (
            "favicon_measured" not in html_features
            and isinstance(html_features.get("favicon_present"), bool)
        ):
            measured.add("favicon")

        if _percentage_is_measured(
            html_features,
            "request_url_external_percentage",
            "resources_measured",
        ):
            measured.add("request_url")

        if _percentage_is_measured(
            html_features,
            "anchor_external_percentage",
            "anchors_measured",
        ):
            measured.add("url_of_anchor")

        if _percentage_is_measured(
            html_features,
            "links_in_tags_external_percentage",
            "tagged_resources_measured",
        ):
            measured.add("links_in_tags")

        external_forms = html_features.get("external_form_actions")
        total_forms = html_features.get("forms")

        if (
            _valid_nonnegative_count(external_forms)
            and _valid_nonnegative_count(total_forms)
            and external_forms <= total_forms
        ):
            measured.add("sfh")

        if _valid_nonnegative_count(
            html_features.get("email_form_actions")
        ):
            measured.add("submitting_to_email")

        original_url = url_features.get("normalized_url")

        if (
            isinstance(original_url, str)
            and original_url
            and isinstance(final_url, str)
            and final_url
        ):
            measured.add("redirect")

        for feature_name, source_name in (
            ("on_mouseover", "onmouseover_present"),
            ("rightclick", "rightclick_blocking"),
            ("popupwindow", "popup_behavior"),
        ):
            if isinstance(html_features.get(source_name), bool):
                measured.add(feature_name)

        if _valid_nonnegative_count(html_features.get("iframe_count")):
            measured.add("iframe")

    unavailable = [
        name
        for name in MODEL_FEATURE_NAMES
        if name not in measured
    ]

    measured_names = [
        name
        for name in MODEL_FEATURE_NAMES
        if name in measured
    ]

    total = len(MODEL_FEATURE_NAMES)
    measured_count = len(measured_names)
    unavailable_count = total - measured_count

    categories = {
        "url": URL_FEATURE_NAMES + ["sslfinal_state"],
        "dns": ["dnsrecord"],
        "html": HTML_FEATURE_NAMES,
        "external_intelligence": EXTERNAL_FEATURE_NAMES,
    }

    by_category = {}

    for category, names in categories.items():
        category_measured = [
            name for name in names if name in measured
        ]

        by_category[category] = {
            "measured": len(category_measured),
            "total": len(names),
            "unavailable": len(names) - len(category_measured),
        }

    return {
        "measured_count": measured_count,
        "total_count": total,
        "unavailable_count": unavailable_count,
        "coverage_ratio": measured_count / total,
        "coverage_percent": round(
            measured_count / total * 100,
            2,
        ),
        "measured_features": measured_names,
        "unavailable_features": unavailable,
        "by_category": by_category,
    }
