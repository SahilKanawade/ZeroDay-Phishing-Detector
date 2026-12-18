
import ipaddress
import re

from urllib.parse import (
    parse_qsl,
    urlencode,
    urlsplit,
    urlunsplit,
)


SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification",
    "secure", "account", "update", "password", "passwd",
    "bank", "confirm", "authenticate", "wallet", "credential",
    "webscr", "recover", "unlock", "validate", "session",
    "payment",
]

SHORTENING_SERVICES = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "lnkd.in",
    "short.io", "s.id", "soo.gd", "trib.al", "v.gd",
    "clck.ru",
}

SUSPICIOUS_QUERY_KEYS = {
    "redirect", "redirect_url", "redirect_uri", "return",
    "return_url", "continue", "next", "url", "target",
    "destination", "callback", "goto", "to",
}

SUSPICIOUS_PATH_TERMS = {
    "login", "signin", "verify", "account", "password",
    "credential", "secure", "payment", "wallet", "auth",
    "recover", "webscr",
}

MAX_URL_LENGTH = 4096


# ============================================================
# URL HELPERS
# ============================================================

def is_ip_address(hostname):
    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def normalize_url(url):
    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    original = url
    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL exceeds the maximum allowed length")

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("URL contains control characters")

    url = url.replace("\\", "/")

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url

    parsed = urlsplit(url)

    scheme = parsed.scheme.lower()

    if scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    if not parsed.hostname:
        raise ValueError("URL does not contain a hostname")

    hostname = parsed.hostname.rstrip(".").lower()

    try:
        ipaddress.ip_address(hostname)
        normalized_hostname = hostname
    except ValueError:
        try:
            normalized_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise ValueError(
                "Invalid internationalized hostname"
            ) from error

    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid URL port") from error

    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Invalid URL port")

    if ":" in normalized_hostname and not normalized_hostname.startswith("["):
        normalized_hostname = f"[{normalized_hostname}]"

    netloc = normalized_hostname

    if port is not None:
        netloc = f"{netloc}:{port}"

    # Do not add "/" when the submitted URL has no path.
    # Never preserve username/password in normalized output.
    normalized = urlunsplit((
        scheme,
        netloc,
        parsed.path,
        parsed.query,
        parsed.fragment,
    ))

    return original, normalized


def sanitize_url(url):
    """
    Remove query values, user information and fragments
    before returning URLs in API analysis results.
    """

    parsed = urlsplit(url)

    safe_query = urlencode([
        (key, "[REDACTED]")
        for key, _ in parse_qsl(
            parsed.query,
            keep_blank_values=True,
            max_num_fields=100,
        )
    ])

    safe_fragment = "[REDACTED]" if parsed.fragment else ""

    return urlunsplit((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        safe_query,
        safe_fragment,
    ))


def count_encoded_sequences(value):
    return len(re.findall(r"%[0-9a-fA-F]{2}", value))


def contains_suspicious_ip_format(hostname):
    return bool(
        hostname and re.fullmatch(r"[0-9.]+", hostname)
    )


# ============================================================
# MAIN URL ANALYSIS
# ============================================================

def analyze_url(url: str):

    original_url, normalized_url = normalize_url(url)

    parsed = urlsplit(normalized_url)

    # Inspect the submitted URL before normalization strips
    # user information from its authority component.
    raw_for_parse = original_url.strip()

    if not re.match(r"^https?://", raw_for_parse, re.IGNORECASE):
        raw_for_parse = "http://" + raw_for_parse

    original_parsed = urlsplit(raw_for_parse)

    having_at_symbol = int(
        "@" in original_parsed.netloc
        or original_parsed.username is not None
        or original_parsed.password is not None
    )

    hostname = parsed.hostname or ""
    hostname_lower = hostname.lower()

    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = normalized_url.lower()

    hostname_parts = [
        part for part in hostname.split(".") if part
    ]

    subdomain_count = max(len(hostname_parts) - 2, 0)
    hyphen_count = hostname.count("-")

    # IP address
    has_ip = int(is_ip_address(hostname))

    unusual_numeric_hostname = int(
        contains_suspicious_ip_format(hostname) and not has_ip
    )

    # URL shortener
    shortining_service = int(any(
        hostname_lower == service
        or hostname_lower.endswith("." + service)
        for service in SHORTENING_SERVICES
    ))

    # URL structure
    double_slash_redirecting = int("//" in path)

    prefix_suffix = -1 if "-" in hostname else 1

    if subdomain_count == 0:
        having_sub_domain = 1
    elif subdomain_count == 1:
        having_sub_domain = 0
    else:
        having_sub_domain = -1

    raw_url_length = len(normalized_url)

    if raw_url_length < 54:
        uci_url_length = 1
    elif raw_url_length <= 75:
        uci_url_length = 0
    else:
        uci_url_length = -1

    # HTTPS
    sslfinal_state = int(parsed.scheme == "https")

    https_token = (
        -1 if "https" in hostname_lower else 1
    )

    # Port
    port = parsed.port

    if port is None:
        has_port = 0
        uci_port = -1
    elif port in (80, 443):
        has_port = 1
        uci_port = -1
    else:
        has_port = 1
        uci_port = 1

    # Suspicious keywords
    suspicious_keywords = [
        keyword for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url_lower
    ]

    suspicious_path_terms = [
        keyword for keyword in SUSPICIOUS_PATH_TERMS
        if keyword in path.lower()
    ]

    # Query parameter names only; values are never returned.
    query_parameters = parse_qsl(
        query,
        keep_blank_values=True,
        max_num_fields=100,
    )

    query_keys = {
        key.lower() for key, _ in query_parameters
    }

    suspicious_query_parameters = sorted(
        query_keys.intersection(SUSPICIOUS_QUERY_KEYS)
    )

    # Encoding
    encoded_sequence_count = count_encoded_sequences(
        normalized_url
    )

    encoded_path_count = count_encoded_sequences(path)

    encoded_character_pattern = int(
        encoded_sequence_count >= 3
    )

    # Internationalized domains
    contains_punycode = int("xn--" in hostname_lower)

    contains_unicode = int(
        any(ord(char) > 127 for char in original_url)
    )

    # Hostname complexity
    numeric_subdomain_count = sum(
        bool(re.fullmatch(r"\d+", part))
        for part in hostname_parts[:-2]
    )

    long_subdomain_count = sum(
        len(part) >= 20
        for part in hostname_parts[:-2]
    )

    excessive_subdomains = int(subdomain_count >= 4)
    multiple_hyphens = int(hyphen_count >= 2)

    # Path complexity
    path_segments = [
        segment for segment in path.split("/") if segment
    ]

    long_path_segments = sum(
        len(segment) >= 30 for segment in path_segments
    )

    suspicious_extension = int(bool(re.search(
        r"\.(?:html?|php|asp|aspx|jsp)/?$",
        path,
        re.IGNORECASE,
    )))

    abnormal_url = -1 if having_at_symbol else 1

    # Evidence signals
    risk_signals = []

    signal_checks = [
        (has_ip, "ip_address_host"),
        (shortining_service, "known_url_shortener"),
        (having_at_symbol, "userinfo_or_at_symbol"),
        (double_slash_redirecting, "double_slash_in_path"),
        (contains_punycode, "punycode_hostname"),
        (contains_unicode, "unicode_url"),
        (encoded_character_pattern, "heavily_encoded_url"),
        (excessive_subdomains, "excessive_subdomains"),
        (multiple_hyphens, "multiple_hostname_hyphens"),
        (numeric_subdomain_count, "numeric_subdomain"),
        (bool(suspicious_query_parameters), "redirect_like_query_parameters"),
        (bool(suspicious_path_terms), "credential_related_path"),
        (unusual_numeric_hostname, "unusual_numeric_hostname"),
        (port not in (None, 80, 443), "nonstandard_port"),
    ]

    for detected, signal_name in signal_checks:
        if detected:
            risk_signals.append(signal_name)

    # Sanitize both returned URL fields.
    safe_url = sanitize_url(normalized_url)

    return {
        "original_url": safe_url,
        "normalized_url": safe_url,

        "raw_url_length": raw_url_length,
        "hostname_length": len(hostname),
        "path_length": len(path),

        "https": sslfinal_state,

        "dot_count": normalized_url.count("."),
        "hyphen_count": normalized_url.count("-"),
        "slash_count": normalized_url.count("/"),
        "question_mark_count": normalized_url.count("?"),
        "equal_count": normalized_url.count("="),

        "at_symbol": having_at_symbol,
        "subdomain_count": subdomain_count,

        "has_ip_address": has_ip,
        "has_port": has_port,

        "suspicious_keyword_count": len(suspicious_keywords),
        "suspicious_keywords": suspicious_keywords,

        # Original 30-feature ML compatibility
        "having_ip_address": -1 if has_ip else 1,
        "url_length": uci_url_length,
        "shortining_service": -1 if shortining_service else 1,
        "having_at_symbol": -1 if having_at_symbol else 1,
        "double_slash_redirecting": (
            -1 if double_slash_redirecting else 1
        ),
        "prefix_suffix": prefix_suffix,
        "having_sub_domain": having_sub_domain,
        "sslfinal_state": sslfinal_state,
        "port": uci_port,
        "https_token": https_token,
        "request_url": 0,
        "abnormal_url": abnormal_url,

        # Advanced signals
        "is_url_shortener": bool(shortining_service),
        "contains_punycode": bool(contains_punycode),
        "contains_unicode": bool(contains_unicode),

        "encoded_sequence_count": encoded_sequence_count,
        "encoded_path_count": encoded_path_count,
        "encoded_character_pattern": bool(
            encoded_character_pattern
        ),

        "numeric_subdomain_count": numeric_subdomain_count,
        "long_subdomain_count": long_subdomain_count,
        "excessive_subdomains": bool(excessive_subdomains),
        "multiple_hyphens": bool(multiple_hyphens),

        "long_path_segments": long_path_segments,
        "path_segment_count": len(path_segments),

        "suspicious_path_terms": suspicious_path_terms,
        "suspicious_query_parameters": (
            suspicious_query_parameters
        ),
        "suspicious_query_parameter_count": len(
            suspicious_query_parameters
        ),

        "suspicious_extension": bool(suspicious_extension),
        "unusual_numeric_hostname": bool(
            unusual_numeric_hostname
        ),

        "risk_signals": risk_signals,
        "risk_signal_count": len(risk_signals),
    }
