from collections import Counter
import ipaddress
import math
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from backend.app.services.threat_intelligence import (
    ABUSED_HOSTING_SUFFIXES,
    KEYWORD_CATEGORIES,
    SUSPICIOUS_DOWNLOAD_EXTENSIONS,
    SUSPICIOUS_TLDS,
)
from backend.app.services.url_analyzer import (
    SHORTENING_SERVICES,
    analyze_brand_impersonation,
    count_encoded_sequences,
    get_registrable_domain,
)
from backend.app.services.url_utils import ensure_http_scheme


URL_NUMERIC_FEATURES = [
    "url_len",
    "host_len",
    "path_len",
    "query_len",
    "reg_label_len",
    "max_sub_len",
    "dot_count",
    "subdomain_count",
    "hyphen_host",
    "hyphen_path",
    "slash_count",
    "query_param_count",
    "encoded_seq_count",
    "at_symbol",
    "double_slash_path",
    "tld_len",
    "digit_count_host",
    "digit_ratio_host",
    "digit_ratio_url",
    "max_label_entropy",
    "path_entropy",
    "vowel_ratio_host",
    "max_consecutive_digits",
    "max_consecutive_consonants",
    "special_char_count",
    "is_ip_host",
    "has_nonstandard_port",
    "is_shortener",
    "is_suspicious_tld",
    "is_abused_hosting",
    "homograph_or_punycode",
    "has_https_in_host",
    "brand_impersonation",
    "brand_typosquatting",
    "embedded_url_in_query",
    "suspicious_download_ext",
    "kw_credential",
    "kw_urgency",
    "kw_finance",
    "kw_recovery",
    "char_continuation_ratio",
]

_VOWELS = frozenset("aeiou")
_EMBEDDED_URL_RE = re.compile(r"(?:https?://|ftp://|%3a%2f%2f)", re.IGNORECASE)
_ALPHA_RUN_RE = re.compile(r"[a-z]+")
_DIGIT_RUN_RE = re.compile(r"\d+")
_OTHER_RUN_RE = re.compile(r"[^a-z0-9]+")
_CONS_RUN_RE = re.compile(r"[bcdfghjklmnpqrstvwxyz]+")
_SPECIAL_RE = re.compile(r"[^a-zA-Z0-9./:_-]")


def _safe_query_pairs(query: str, limit: int = 50) -> list[tuple[str, str]]:
    if not query:
        return []
    try:
        return parse_qsl(query, keep_blank_values=True, max_num_fields=limit)
    except ValueError:
        parts = query.split("&", limit)[:limit]
        pairs = []
        for part in parts:
            if "=" in part:
                k, v = part.split("=", 1)
                pairs.append((k, v))
            elif part:
                pairs.append((part, ""))
        return pairs


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip(hostname: str) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _has_mixed_script(hostname: str) -> bool:
    scripts = set()
    for ch in hostname:
        code = ord(ch)
        if code < 128:
            if ch.isalpha():
                scripts.add("latin")
            continue
        if 0x0400 <= code <= 0x052F:
            scripts.add("cyrillic")
        elif 0x0370 <= code <= 0x03FF:
            scripts.add("greek")
        elif 0x00C0 <= code <= 0x024F:
            scripts.add("latin_ext")
        else:
            scripts.add("other")
    return ("latin" in scripts and bool(scripts & {"cyrillic", "greek", "other"})) or (
        len(scripts & {"cyrillic", "greek", "other"}) > 1
    )


def _max_run(text: str, pattern: re.Pattern) -> int:
    matches = pattern.findall(text)
    return max((len(m) for m in matches), default=0)


def _char_continuation_ratio(text: str) -> float:
    if not text:
        return 0.0
    max_alpha = _max_run(text, _ALPHA_RUN_RE)
    max_digit = _max_run(text, _DIGIT_RUN_RE)
    max_other = _max_run(text, _OTHER_RUN_RE)
    return (max_alpha + max_digit + max_other) / len(text)


def extract_url_representation(raw_url: str) -> tuple[str, list[float], str]:
    """
    Extract shortcut-free URL text (for char n-gram TF-IDF), numeric vector,
    and estimated registrable domain (for domain-grouped evaluation).

    Deliberately excludes scheme (http/https) and leading "www." from model
    inputs to prevent dataset collection shortcuts.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return "", [0.0] * len(URL_NUMERIC_FEATURES), ""

    cleaned = raw_url.strip()
    try:
        normalized = ensure_http_scheme(cleaned, default_scheme="https")
    except ValueError:
        normalized = cleaned if "://" in cleaned else "https://" + cleaned

    raw_host = ""
    try:
        raw_parsed = urlsplit(cleaned if "://" in cleaned else "https://" + cleaned)
        raw_host = (raw_parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        pass

    try:
        parsed = urlsplit(normalized)
    except ValueError:
        return "", [0.0] * len(URL_NUMERIC_FEATURES), ""

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if hostname.startswith("www.") and len(hostname) > 4:
        model_host = hostname[4:]
    else:
        model_host = hostname

    path = parsed.path or ""
    query = parsed.query or ""
    if path == "/":
        path = ""

    # IDNA-normalize only for safe registrable check; keep raw for mixed-script check.
    is_ip_host = _is_ip(model_host)
    if is_ip_host:
        reg_domain = model_host
        reg_label = ""
        labels = []
        subdomains = []
        tld_len = 0
    else:
        reg_domain = get_registrable_domain(model_host)
        reg_parts = reg_domain.split(".")
        reg_label = reg_parts[0] if reg_parts else ""
        labels = [lbl for lbl in model_host.split(".") if lbl]
        reg_count = len(reg_parts)
        subdomains = labels[:-reg_count] if len(labels) > reg_count else []
        tld_len = len(reg_parts[-1]) if len(reg_parts) >= 2 else 0

    try:
        port = parsed.port
    except ValueError:
        port = None
    has_nonstandard_port = 1.0 if (port is not None and port not in (80, 443)) else 0.0

    # Keep text representation scheme- and www-agnostic; cap length for speed.
    # Retain query keys (not opaque random values) plus host and path.
    query_pairs = _safe_query_pairs(query, limit=50)
    query_keys = "&".join(key.lower() for key, _ in query_pairs[:20])
    text_body = f"{model_host}{path.lower()}"
    if query_keys:
        text_body = f"{text_body}?{query_keys}"
    model_text = text_body[:200]

    url_for_stats = f"{model_host}{path}" + (f"?{query}" if query else "")
    url_lower = url_for_stats.lower()

    host_alnum = [c for c in model_host if c.isalnum()]
    host_alpha = [c for c in model_host if c.isalpha()]
    url_alnum = [c for c in url_for_stats if c.isalnum()]

    digit_count_host = sum(c.isdigit() for c in model_host)
    digit_ratio_host = digit_count_host / len(host_alnum) if host_alnum else 0.0
    digit_ratio_url = (
        sum(c.isdigit() for c in url_for_stats) / len(url_alnum) if url_alnum else 0.0
    )
    vowel_ratio_host = (
        sum(c in _VOWELS for c in host_alpha) / len(host_alpha) if host_alpha else 0.0
    )

    candidate_labels = [lbl for lbl in labels[:-1] if lbl] if len(labels) >= 2 else labels
    max_label_entropy = max((_entropy(lbl) for lbl in candidate_labels), default=0.0)
    path_entropy = _entropy(path.strip("/"))

    host_no_dots = model_host.replace(".", "")
    max_consec_digits = float(_max_run(host_no_dots, _DIGIT_RUN_RE))
    max_consec_cons = float(_max_run(host_no_dots, _CONS_RUN_RE))

    is_shortener = 1.0 if any(
        model_host == svc or model_host.endswith("." + svc)
        for svc in SHORTENING_SERVICES
    ) else 0.0
    is_suspicious_tld = 1.0 if any(
        model_host.endswith(tld) for tld in SUSPICIOUS_TLDS
    ) else 0.0
    is_abused_hosting = 1.0 if any(
        model_host.endswith(sfx) for sfx in ABUSED_HOSTING_SUFFIXES
    ) else 0.0
    homograph_or_punycode = 1.0 if (
        "xn--" in model_host or _has_mixed_script(raw_host or hostname)
    ) else 0.0
    has_https_in_host = 1.0 if "https" in model_host else 0.0

    brand_info = analyze_brand_impersonation(model_host)
    brand_imp = 1.0 if brand_info["brand_impersonation"] else 0.0
    brand_typo = 1.0 if brand_info["brand_typosquatting"] else 0.0

    decoded_query = unquote(query) if query else ""
    embedded_url = 1.0 if (
        query and (_EMBEDDED_URL_RE.search(query) or _EMBEDDED_URL_RE.search(decoded_query))
    ) else 0.0
    suspicious_dl = 1.0 if path.lower().endswith(SUSPICIOUS_DOWNLOAD_EXTENSIONS) else 0.0

    kw_cred = float(sum(1 for w in KEYWORD_CATEGORIES["credential"] if w in url_lower))
    kw_urg = float(sum(1 for w in KEYWORD_CATEGORIES["urgency"] if w in url_lower))
    kw_fin = float(sum(1 for w in KEYWORD_CATEGORIES["finance"] if w in url_lower))
    kw_rec = float(sum(1 for w in KEYWORD_CATEGORIES["account_recovery"] if w in url_lower))

    at_symbol = 1.0 if "@" in cleaned.split("?", 1)[0].split("#", 1)[0] else 0.0
    double_slash_path = 1.0 if "//" in path else 0.0
    query_param_count = float(len(query_pairs))
    encoded_seq_count = float(count_encoded_sequences(url_for_stats))

    numeric = [
        float(len(url_for_stats)),
        float(len(model_host)),
        float(len(path)),
        float(len(query)),
        float(len(reg_label)),
        float(max((len(s) for s in subdomains), default=0)),
        float(model_host.count(".")),
        float(len(subdomains)),
        float(model_host.count("-")),
        float(path.count("-")),
        float(path.count("/")),
        query_param_count,
        encoded_seq_count,
        at_symbol,
        double_slash_path,
        float(tld_len),
        float(digit_count_host),
        round(digit_ratio_host, 4),
        round(digit_ratio_url, 4),
        round(max_label_entropy, 4),
        round(path_entropy, 4),
        round(vowel_ratio_host, 4),
        max_consec_digits,
        max_consec_cons,
        float(len(_SPECIAL_RE.findall(url_for_stats))),
        1.0 if is_ip_host else 0.0,
        has_nonstandard_port,
        is_shortener,
        is_suspicious_tld,
        is_abused_hosting,
        homograph_or_punycode,
        has_https_in_host,
        brand_imp,
        brand_typo,
        embedded_url,
        suspicious_dl,
        kw_cred,
        kw_urg,
        kw_fin,
        kw_rec,
        round(_char_continuation_ratio(model_host), 4),
    ]

    return model_text, numeric, reg_domain
