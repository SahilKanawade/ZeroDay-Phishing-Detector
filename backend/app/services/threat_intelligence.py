import ipaddress
import os
import threading
import time

from urllib.parse import urlparse

import requests


PHISHTANK_API_URL = "https://checkurl.phishtank.com/checkurl/"
PHISHTANK_USER_AGENT = "phishtank/ZeroDayPhishingDetector"

PHISHTANK_TIMEOUT = (3, 5)
CACHE_TTL_SECONDS = 600
ERROR_CACHE_TTL_SECONDS = 30
MAX_CACHE_ENTRIES = 5000

_cache = {}
_cache_lock = threading.Lock()


SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "password",
    "credential",
    "bank",
    "payment",
    "wallet",
    "support",
    "recover",
    "unlock",
]


SUSPICIOUS_TLDS = {
    ".zip",
    ".mov",
    ".click",
    ".top",
    ".xyz",
    ".work",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
}


def check_ip_address(hostname):
    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _truthy(value):
    return value is True or str(value).strip().lower() in {
        "y", "yes", "true", "1"
    }


def _extract_result(payload):
    if not isinstance(payload, dict):
        return None

    results = payload.get("results")

    if not isinstance(results, dict):
        return None

    if "in_database" in results:
        return results

    for item in results.values():
        if isinstance(item, dict) and "in_database" in item:
            return item

    return None


def _cache_get(url):
    now = time.monotonic()

    with _cache_lock:
        entry = _cache.get(url)

        if entry is None:
            return None

        expires_at, value = entry

        if now >= expires_at:
            _cache.pop(url, None)
            return None

        return dict(value)


def _cache_set(url, value, ttl):
    now = time.monotonic()

    with _cache_lock:
        if len(_cache) >= MAX_CACHE_ENTRIES:
            expired = [
                key
                for key, (expires, _) in _cache.items()
                if expires <= now
            ]

            for key in expired:
                _cache.pop(key, None)

            if len(_cache) >= MAX_CACHE_ENTRIES:
                _cache.pop(next(iter(_cache)), None)

        _cache[url] = (now + ttl, dict(value))


def _check_phishtank(url):
    """
    Check a URL against PhishTank.

    URLs are transmitted to PhishTank only when
    PHISHTANK_ENABLED is explicitly set to true.

    A missing API key is permitted by PhishTank,
    but may result in stricter rate limits.
    """

    enabled = os.getenv(
        "PHISHTANK_ENABLED", "false"
    ).strip().lower() in {"1", "true", "yes", "on"}

    if not enabled:
        return {
            "reputation_status": "not_checked",
            "threat_intelligence_available": False,
            "provider": "PhishTank",
            "phishing_match": False,
        }

    cached = _cache_get(url)

    if cached is not None:
        return cached

    data = {
        "url": url,
        "format": "json",
    }

    app_key = os.getenv("PHISHTANK_APP_KEY", "").strip()

    if app_key:
        data["app_key"] = app_key

    try:
        response = requests.post(
            PHISHTANK_API_URL,
            data=data,
            headers={
                "User-Agent": PHISHTANK_USER_AGENT,
                "Accept": "application/json",
            },
            timeout=PHISHTANK_TIMEOUT,
            allow_redirects=False,
            verify=True,
        )

        response.raise_for_status()

        payload = response.json()
        match = _extract_result(payload)

        if match is None:
            raise ValueError("Unexpected PhishTank response structure")

        in_database = _truthy(match.get("in_database"))
        verified = _truthy(match.get("verified"))
        valid = _truthy(match.get("valid"))

        if in_database and verified and valid:
            result = {
                "reputation_status": "confirmed_phishing",
                "threat_intelligence_available": True,
                "provider": "PhishTank",
                "phishing_match": True,
                "phish_id": str(match.get("phish_id", "")),
                "verified": True,
                "valid": True,
            }

        elif in_database:
            result = {
                "reputation_status": "unverified",
                "threat_intelligence_available": True,
                "provider": "PhishTank",
                "phishing_match": False,
                "verified": verified,
                "valid": valid,
            }

        else:
            result = {
                "reputation_status": "not_found",
                "threat_intelligence_available": True,
                "provider": "PhishTank",
                "phishing_match": False,
                "verified": False,
                "valid": False,
            }

        _cache_set(url, result, CACHE_TTL_SECONDS)
        return dict(result)

    except Exception:
        # Never expose submitted URLs, API keys, or provider
        # response bodies in application logs.
        result = {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "PhishTank",
            "phishing_match": False,
        }

        _cache_set(url, result, ERROR_CACHE_TTL_SECONDS)
        return dict(result)


def analyze_threat_intelligence(url):
    """
    Combine local URL indicators with optional PhishTank
    reputation checking.

    A feed match requires an exact verified and valid
    PhishTank URL record.

    A feed miss does not prove that a URL is legitimate.
    """

    if not isinstance(url, str):
        url = ""

    url = url.strip()

    if not url:
        return {
            "threat_intelligence_available": False,
            "reputation_status": "unavailable",
            "provider": "PhishTank",
            "phishing_match": False,
            "suspicious_keyword_count": 0,
            "suspicious_keywords": [],
            "suspicious_tld": False,
            "tld": "",
            "ip_based_url": False,
            "domain_length": 0,
            "threat_indicators": [],
            "threat_score": 0,
            "threat_level": "low",
        }

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)

    hostname = (parsed.hostname or "").lower()
    full_url = url.lower()

    result = {
        "threat_intelligence_available": False,
        "reputation_status": "not_checked",
        "provider": "PhishTank",
        "phishing_match": False,
        "suspicious_keyword_count": 0,
        "suspicious_keywords": [],
        "suspicious_tld": False,
        "tld": "",
        "ip_based_url": False,
        "domain_length": len(hostname),
        "threat_indicators": [],
        "threat_score": 0,
        "threat_level": "low",
    }

    # IP-based URL
    if check_ip_address(hostname):
        result["ip_based_url"] = True
        result["threat_indicators"].append(
            "URL uses an IP address instead of a domain"
        )
        result["threat_score"] += 20

    # Suspicious keywords
    detected_keywords = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in full_url
    ]

    detected_keywords = list(dict.fromkeys(detected_keywords))

    result["suspicious_keywords"] = detected_keywords
    result["suspicious_keyword_count"] = len(detected_keywords)

    if len(detected_keywords) >= 4:
        result["threat_score"] += 20
        result["threat_indicators"].append(
            "Multiple credential or account-related keywords detected"
        )

    elif len(detected_keywords) >= 2:
        result["threat_score"] += 10
        result["threat_indicators"].append(
            "Multiple suspicious keywords detected"
        )

    elif len(detected_keywords) == 1:
        result["threat_score"] += 5
        result["threat_indicators"].append(
            "Suspicious keyword detected"
        )

    # TLD
    matched_tld = next(
        (
            tld
            for tld in sorted(SUSPICIOUS_TLDS, key=len, reverse=True)
            if hostname.endswith(tld)
        ),
        "",
    )

    if matched_tld:
        result["suspicious_tld"] = True
        result["tld"] = matched_tld
        result["threat_score"] += 10
        result["threat_indicators"].append(
            f"Domain uses a TLD included in the local indicator list: {matched_tld}"
        )

    else:
        parts = hostname.split(".")

        if len(parts) >= 2:
            result["tld"] = "." + parts[-1]

    # Long domain
    if len(hostname) > 30:
        result["threat_score"] += 5
        result["threat_indicators"].append(
            "Domain name is unusually long"
        )

    # Excessive hyphens
    if hostname.count("-") >= 2:
        result["threat_score"] += 5
        result["threat_indicators"].append(
            "Multiple hyphens detected in domain"
        )

    # HTTPS
    if parsed.scheme == "https":
        result["threat_indicators"].append(
            "HTTPS is present; encryption alone does not establish trust"
        )

    # Reputation check
    reputation = _check_phishtank(url)
    result.update(reputation)

    if reputation["reputation_status"] == "confirmed_phishing":
        result["threat_score"] = 100
        result["threat_indicators"].append(
            "URL exactly matches a verified and online PhishTank phishing record"
        )

    result["threat_score"] = min(
        max(result["threat_score"], 0),
        100,
    )

    if result["threat_score"] >= 50:
        result["threat_level"] = "high"
    elif result["threat_score"] >= 25:
        result["threat_level"] = "medium"
    else:
        result["threat_level"] = "low"

    return result