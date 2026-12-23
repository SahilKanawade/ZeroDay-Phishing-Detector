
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


# Known brands and their official registrable domains.
# This is a conservative, manually maintained detection list.
BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "ebay": {"ebay.com"},
    "microsoft": {"microsoft.com", "live.com"},
    "google": {"google.com"},
    "apple": {"apple.com"},
    "amazon": {"amazon.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "github": {"github.com"},
    "outlook": {"outlook.com", "live.com"},
    "yahoo": {"yahoo.com"},
    "docusign": {"docusign.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "visa": {"visa.com"},
    "mastercard": {"mastercard.com"},
    "americanexpress": {"americanexpress.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "sbi": {"sbi.co.in"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "irctc": {"irctc.co.in"},
    "gov": {"india.gov.in"},
}

# Common multi-label suffixes used to estimate the registrable domain.
# This is intentionally not presented as a complete Public Suffix List.
COMMON_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au",
    "co.nz", "org.nz", "govt.nz",
    "co.in", "firm.in", "net.in", "org.in",
    "gen.in", "ind.in",
    "com.br", "com.cn", "com.sg", "com.my",
    "com.mx", "com.tr", "com.ar", "com.tw",
    "co.jp", "co.kr", "co.za", "com.hk",
}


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
        url = "https://" + url

    try:
        parsed = urlsplit(url)
    except ValueError as error:
        raise ValueError("Invalid URL structure") from error

    scheme = parsed.scheme.lower()

    if scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    if not parsed.hostname:
        raise ValueError("URL does not contain a hostname")

    hostname = parsed.hostname.rstrip(".").lower()

    if not hostname:
        raise ValueError("URL does not contain a valid hostname")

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
    Remove query values and fragments before returning URLs.
    Never expose submitted credentials or query values.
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
# DOMAIN AND BRAND DETECTION
# ============================================================

def get_registrable_domain(hostname):
    """
    Estimate the registrable domain using common multi-label
    suffixes. This is not a complete Public Suffix List parser.
    """

    hostname = (hostname or "").lower().strip(".")

    if not hostname or is_ip_address(hostname):
        return hostname

    labels = hostname.split(".")

    if len(labels) <= 2:
        return hostname

    suffix_two = ".".join(labels[-2:])

    if suffix_two in COMMON_MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])

    return ".".join(labels[-2:])


def levenshtein_distance(first, second, maximum=1):
    """
    Bounded edit distance. Returns maximum + 1 when the
    strings are clearly too different.
    """

    if abs(len(first) - len(second)) > maximum:
        return maximum + 1

    previous = list(range(len(second) + 1))

    for row, char_first in enumerate(first, start=1):
        current = [row]
        row_minimum = row

        for column, char_second in enumerate(second, start=1):
            cost = 0 if char_first == char_second else 1

            value = min(
                current[column - 1] + 1,
                previous[column] + 1,
                previous[column - 1] + cost,
            )

            current.append(value)
            row_minimum = min(row_minimum, value)

        if row_minimum > maximum:
            return maximum + 1

        previous = current

    return previous[-1]



def normalize_brand_lookalike_label(label):
    """
    Normalize common digit substitutions used in brand
    impersonation domains.

    This is only used for comparison with known brand names.
    It does not modify the submitted URL or hostname.
    """
    substitutions = {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
    }

    normalized = []
    substitution_count = 0

    for character in (label or "").lower():
        replacement = substitutions.get(character)

        if replacement is not None:
            normalized.append(replacement)
            substitution_count += 1
        else:
            normalized.append(character)

    return "".join(normalized), substitution_count


def analyze_brand_impersonation(hostname):
    """
    Detect known brand names in deceptive hostnames,
    conservative one-character domain typos, and common
    digit-substitution lookalikes.

    Official domains and their subdomains are excluded.
    URL path and query text are not used as brand evidence.
    """

    hostname = (hostname or "").lower().strip(".")

    result = {
        "brand_impersonation": False,
        "brand_typosquatting": False,
        "brand_matches": [],
        "brand_impersonation_details": [],
    }

    if not hostname or is_ip_address(hostname):
        return result

    registrable_domain = get_registrable_domain(hostname)
    domain_labels = registrable_domain.split(".")
    registrable_label = (
        domain_labels[0] if domain_labels else ""
    )

    host_labels = hostname.split(".")

    normalized_label, substitution_count = (
        normalize_brand_lookalike_label(registrable_label)
    )

    for brand, official_domains in BRAND_DOMAINS.items():

        # Never flag official brand domains or their subdomains.
        if any(
            hostname == official
            or hostname.endswith("." + official)
            for official in official_domains
        ):
            continue

        # Exact brand token in a hostname label.
        exact_brand_in_host = any(
            label == brand or brand in label
            for label in host_labels
        )

        if exact_brand_in_host:
            result["brand_impersonation"] = True
            result["brand_matches"].append(brand)
            result["brand_impersonation_details"].append({
                "brand": brand,
                "observed_domain": registrable_domain,
                "official_domains": sorted(official_domains),
                "match_type": "brand_token_in_hostname",
            })
            continue

        if len(brand) < 5 or not registrable_label:
            continue

        # Detect digit substitutions only when normalization
        # produces an exact known brand name.
        if (
            substitution_count > 0
            and normalized_label == brand
        ):
            result["brand_typosquatting"] = True
            result["brand_matches"].append(brand)
            result["brand_impersonation_details"].append({
                "brand": brand,
                "observed_domain": registrable_domain,
                "official_domains": sorted(official_domains),
                "match_type": "digit_substitution",
                "normalized_label": normalized_label,
                "substitution_count": substitution_count,
            })
            continue

        # Preserve the existing one-character typo detection.
        distance = levenshtein_distance(
            registrable_label,
            brand,
            maximum=1,
        )

        if distance == 1:
            result["brand_typosquatting"] = True
            result["brand_matches"].append(brand)
            result["brand_impersonation_details"].append({
                "brand": brand,
                "observed_domain": registrable_domain,
                "official_domains": sorted(official_domains),
                "match_type": "possible_one_character_typo",
            })

    result["brand_matches"] = sorted(
        set(result["brand_matches"])
    )

    return result

    registrable_domain = get_registrable_domain(hostname)
    domain_labels = registrable_domain.split(".")
    registrable_label = (
        domain_labels[0] if domain_labels else ""
    )

    host_labels = hostname.split(".")

    for brand, official_domains in BRAND_DOMAINS.items():

        # Legitimate official domains and their subdomains.
        if any(
            hostname == official
            or hostname.endswith("." + official)
            for official in official_domains
        ):
            continue

        # Exact brand token in a hostname label, including
        # deceptive constructions such as paypal.com.evil.test.
        exact_brand_in_host = any(
            label == brand
            or brand in label
            for label in host_labels
        )

        if exact_brand_in_host:
            result["brand_impersonation"] = True
            result["brand_matches"].append(brand)
            result["brand_impersonation_details"].append({
                "brand": brand,
                "observed_domain": registrable_domain,
                "official_domains": sorted(official_domains),
                "match_type": "brand_token_in_hostname",
            })
            continue

        # Only compare the registrable label, not arbitrary
        # subdomain labels, to avoid noisy typo detections.
        # One edit is allowed for brand roots of 5+ characters.
        if len(brand) >= 5 and registrable_label:
            distance = levenshtein_distance(
                registrable_label,
                brand,
                maximum=1,
            )

            if distance == 1:
                result["brand_typosquatting"] = True
                result["brand_matches"].append(brand)
                result["brand_impersonation_details"].append({
                    "brand": brand,
                    "observed_domain": registrable_domain,
                    "official_domains": sorted(official_domains),
                    "match_type": "possible_one_character_typo",
                })

    result["brand_matches"] = sorted(set(result["brand_matches"]))

    return result


# ============================================================
# MAIN URL ANALYSIS
# ============================================================

def analyze_url(url: str):

    original_url, normalized_url = normalize_url(url)

    parsed = urlsplit(normalized_url)

    raw_for_parse = original_url.strip()

    if not re.match(r"^https?://", raw_for_parse, re.IGNORECASE):
        raw_for_parse = "https://" + raw_for_parse

    try:
        original_parsed = urlsplit(raw_for_parse)
        original_username = original_parsed.username
        original_password = original_parsed.password
    except ValueError as error:
        raise ValueError("Invalid URL authority") from error

    having_at_symbol = int(
        "@" in original_parsed.netloc
        or original_username is not None
        or original_password is not None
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

    # HTTPS certificate verification is not performed here.
    sslfinal_state = 0

    https_token = (
        -1 if "https" in hostname_lower else 1
    )

    # Port
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid URL port") from error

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

    # Query parameter names only. Values are never returned.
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

    # Brand impersonation and typosquatting.
    brand_analysis = analyze_brand_impersonation(hostname)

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
        (
            bool(suspicious_query_parameters),
            "redirect_like_query_parameters",
        ),
        (
            bool(suspicious_path_terms),
            "credential_related_path",
        ),
        (unusual_numeric_hostname, "unusual_numeric_hostname"),
        (
            port not in (None, 80, 443),
            "nonstandard_port",
        ),
        (
            brand_analysis["brand_impersonation"],
            "brand_impersonation",
        ),
        (
            brand_analysis["brand_typosquatting"],
            "brand_typosquatting",
        ),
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

        # Original 30-feature ML compatibility.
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

        # Advanced URL signals.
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

        # New brand detection evidence.
        "registrable_domain": get_registrable_domain(hostname),
        "brand_impersonation": brand_analysis[
            "brand_impersonation"
        ],
        "brand_typosquatting": brand_analysis[
            "brand_typosquatting"
        ],
        "brand_matches": brand_analysis["brand_matches"],
        "brand_impersonation_details": brand_analysis[
            "brand_impersonation_details"
        ],

        "risk_signals": risk_signals,
        "risk_signal_count": len(risk_signals),
    }
