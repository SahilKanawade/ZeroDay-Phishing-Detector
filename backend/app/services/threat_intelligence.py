from collections import Counter
import hashlib
from datetime import datetime, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from urllib.parse import unquote, urlparse

import joblib
import numpy as np
import requests

from backend.app.services.url_utils import (
    ensure_http_scheme,
    sanitize_url_for_reputation,
)


PHISHTANK_API_URL = "https://checkurl.phishtank.com/checkurl/"
PHISHTANK_USER_AGENT = "phishtank/ZeroDayPhishingDetector"
URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
SAFE_BROWSING_API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
RDAP_API_URL = "https://rdap.org/domain/"

PHISHTANK_TIMEOUT = (3, 5)
PROVIDER_TIMEOUT = (3, 5)
MAX_PHISHTANK_RESPONSE_BYTES = 1024 * 1024
MAX_PROVIDER_RESPONSE_BYTES = 1024 * 1024
MAX_OPENPHISH_FEED_BYTES = 4 * 1024 * 1024
CACHE_TTL_SECONDS = 600
RDAP_CACHE_TTL_SECONDS = 3600
OPENPHISH_FEED_TTL_SECONDS = 1800
ERROR_CACHE_TTL_SECONDS = 30
MAX_CACHE_ENTRIES = 5000

_cache = {}
_cache_lock = threading.Lock()
_openphish_lock = threading.Lock()
_openphish_state = {
    "expires_at": 0.0,
    "urls": set(),
    "hosts": set(),
    "available": False,
}

_LOCAL_FEED_PATH = (
    Path(__file__).resolve().parents[3]
    / "ml"
    / "models"
    / "active_phish_index.pkl"
)
_local_feed_lock = threading.Lock()
_local_feed_index = None
_local_feed_loaded = False


def _get_local_feed_index():
    global _local_feed_index, _local_feed_loaded
    if _local_feed_loaded:
        return _local_feed_index
    with _local_feed_lock:
        if _local_feed_loaded:
            return _local_feed_index
        try:
            if _LOCAL_FEED_PATH.exists():
                loaded = joblib.load(_LOCAL_FEED_PATH)
                if isinstance(loaded, dict) and "host_hashes" in loaded and "url_hashes" in loaded:
                    _local_feed_index = loaded
        except Exception:
            _local_feed_index = None
        _local_feed_loaded = True
        return _local_feed_index


def _hash64(value: str) -> np.uint64:
    digest = hashlib.blake2b(value.encode("utf-8", errors="ignore"), digest_size=8).digest()
    return np.uint64(int.from_bytes(digest, "big"))


def _sorted_contains(array: np.ndarray, key: np.uint64) -> bool:
    if array is None or len(array) == 0:
        return False
    idx = int(np.searchsorted(array, key))
    return idx < len(array) and array[idx] == key


def _check_local_worldwide_feed(url: str) -> dict:
    """
    Match a URL locally against the compact worldwide phishing feed index
    (Phishing.Database + Phishing Army + OpenPhish). Zero network traffic.
    """
    if os.getenv("LOCAL_FEED_ENABLED", "true").strip().lower() not in {"1", "true", "yes", "on"}:
        return {
            "reputation_status": "not_checked",
            "threat_intelligence_available": False,
            "provider": "LocalWorldwideFeed",
            "phishing_match": False,
            "entries": 0,
        }

    index = _get_local_feed_index()
    if index is None:
        return {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "LocalWorldwideFeed",
            "phishing_match": False,
            "entries": 0,
        }

    total_entries = int(index.get("host_count", 0)) + int(index.get("url_count", 0))
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").rstrip(".").lower()
        if host.startswith("www."):
            host = host[4:]
        path = (parsed.path or "").rstrip("/").lower()
    except (ValueError, TypeError):
        return {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "LocalWorldwideFeed",
            "phishing_match": False,
            "entries": total_entries,
        }

    url_hit = bool(host and path and _sorted_contains(index["url_hashes"], _hash64(f"{host}{path}")))
    host_hit = bool(host and _sorted_contains(index["host_hashes"], _hash64(host)))

    if url_hit or host_hit:
        return {
            "reputation_status": "confirmed_phishing",
            "threat_intelligence_available": True,
            "provider": "LocalWorldwideFeed",
            "phishing_match": True,
            "verified": True,
            "valid": True,
            "match_scope": "url" if url_hit else "host",
            "entries": total_entries,
        }

    return {
        "reputation_status": "not_found",
        "threat_intelligence_available": True,
        "provider": "LocalWorldwideFeed",
        "phishing_match": False,
        "verified": False,
        "valid": False,
        "entries": total_entries,
    }

# Backwards-compatible flat list used by legacy callers.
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

KEYWORD_CATEGORIES = {
    "credential": {
        "login",
        "signin",
        "password",
        "passwd",
        "credential",
        "passcode",
        "otp",
        "2fa",
        "sso",
        "webscr",
    },
    "urgency": {
        "urgent",
        "suspended",
        "suspend",
        "locked",
        "expire",
        "expired",
        "warning",
        "alert",
        "action-required",
        "immediately",
        "unauthorized",
    },
    "finance": {
        "bank",
        "payment",
        "wallet",
        "invoice",
        "refund",
        "billing",
        "crypto",
        "seedphrase",
    },
    "account_recovery": {
        "verify",
        "verification",
        "account",
        "update",
        "confirm",
        "recover",
        "unlock",
        "validate",
        "secure",
        "support",
    },
}

SUSPICIOUS_TLDS = {
    ".zip", ".mov", ".click", ".top", ".xyz", ".work",
    ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".rest", ".sbs", ".cfd", ".icu", ".cam",
    ".monster", ".quest", ".hair", ".beauty", ".skin",
    ".loan", ".win", ".bid", ".racing", ".date", ".review",
    ".stream", ".download", ".gdn", ".party", ".accountant",
    ".faith", ".science", ".trade", ".webcam", ".kim",
    ".country", ".cricket", ".fit", ".surf", ".lol", ".shop",
    ".support",
}

ABUSED_HOSTING_SUFFIXES = {
    ".trycloudflare.com",
    ".ngrok-free.app",
    ".ngrok.io",
    ".duckdns.org",
    ".no-ip.org",
    ".ddns.net",
    ".bplaced.net",
    ".000webhostapp.com",
    ".weeblysite.com",
    ".workers.dev",
    ".pages.dev",
    ".firebaseapp.com",
    ".web.app",
    ".glitch.me",
    ".repl.co",
}

SUSPICIOUS_DOWNLOAD_EXTENSIONS = (
    ".exe", ".apk", ".scr", ".msi", ".iso", ".bat",
    ".ps1", ".vbs", ".hta", ".lnk", ".jar", ".zip", ".rar",
)

_COMMON_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au",
    "co.nz", "org.nz", "govt.nz",
    "co.in", "firm.in", "net.in", "org.in",
    "gen.in", "ind.in", "gov.in", "nic.in", "ac.in", "edu.in",
    "com.br", "com.cn", "com.sg", "com.my",
    "com.mx", "com.tr", "com.ar", "com.tw",
    "co.jp", "co.kr", "co.za", "co.id", "com.hk",
}

_SAFE_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_EMBEDDED_URL_RE = re.compile(r"(?:https?://|ftp://|%3a%2f%2f)", re.IGNORECASE)


def _env_enabled(name: str) -> bool:
    return os.getenv(name, "false").strip().lower() in {"1", "true", "yes", "on"}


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


def _registrable_domain(hostname: str) -> str:
    hostname = (hostname or "").lower().strip(".")
    if not hostname or check_ip_address(hostname):
        return hostname
    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    if ".".join(labels[-2:]) in _COMMON_MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _detect_scripts(hostname: str) -> dict:
    """Detect mixed-script / non-ASCII homograph risk in hostnames."""
    scripts = set()
    for char in hostname:
        code = ord(char)
        if code < 128:
            if char.isalpha():
                scripts.add("latin")
            continue
        if 0x0400 <= code <= 0x04FF or 0x0500 <= code <= 0x052F:
            scripts.add("cyrillic")
        elif 0x0370 <= code <= 0x03FF:
            scripts.add("greek")
        elif 0x00C0 <= code <= 0x024F:
            scripts.add("latin_extended")
        else:
            scripts.add("non_latin")

    mixed_script = (
        ("latin" in scripts and bool(scripts & {"cyrillic", "greek", "non_latin"}))
        or len(scripts & {"cyrillic", "greek", "non_latin"}) > 1
    )
    punycode = "xn--" in hostname.lower()
    return {
        "scripts": sorted(scripts),
        "mixed_script": mixed_script,
        "punycode": punycode,
        "homograph_detected": mixed_script or punycode,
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


def _cache_get(key):
    now = time.monotonic()

    with _cache_lock:
        entry = _cache.get(key)

        if entry is None:
            return None

        expires_at, value = entry

        if now >= expires_at:
            _cache.pop(key, None)
            return None

        return dict(value)


def _cache_set(key, value, ttl):
    now = time.monotonic()

    with _cache_lock:
        if len(_cache) >= MAX_CACHE_ENTRIES:
            expired = [
                cache_key
                for cache_key, (expires, _) in _cache.items()
                if expires <= now
            ]

            for cache_key in expired:
                _cache.pop(cache_key, None)

            if len(_cache) >= MAX_CACHE_ENTRIES:
                _cache.pop(next(iter(_cache)), None)

        _cache[key] = (now + ttl, dict(value))


def _read_bounded_bytes(response, max_bytes: int) -> bytes:
    content_length = getattr(response, "headers", {}).get("Content-Length")
    if content_length:
        try:
            length = int(content_length)
            if length < 0 or length > max_bytes:
                raise ValueError("Provider response exceeds size limit")
        except ValueError as exc:
            raise ValueError("Invalid provider Content-Length") from exc

    body = bytearray()
    for chunk in response.iter_content(chunk_size=16384):
        if not chunk:
            continue
        body.extend(chunk)
        if len(body) > max_bytes:
            raise ValueError("Provider response exceeds size limit")
    return bytes(body)


def _read_bounded_json(response, max_bytes: int = MAX_PHISHTANK_RESPONSE_BYTES):
    """Parse JSON from a response while enforcing a maximum byte size."""
    if not hasattr(response, "iter_content"):
        return response.json()
    return json.loads(_read_bounded_bytes(response, max_bytes).decode("utf-8"))


def _prepare_lookup_url(url: str) -> str:
    include_query = _env_enabled("PHISHTANK_INCLUDE_QUERY")
    return sanitize_url_for_reputation(
        ensure_http_scheme(url, default_scheme="https"),
        include_query=include_query,
    )


def _check_phishtank(url):
    """
    Check a URL against PhishTank.

    URLs are transmitted to PhishTank only when
    PHISHTANK_ENABLED is explicitly set to true.
    Credentials and fragments are always stripped; query strings
    are stripped unless PHISHTANK_INCLUDE_QUERY is explicitly true.
    """

    if not _env_enabled("PHISHTANK_ENABLED"):
        return {
            "reputation_status": "not_checked",
            "threat_intelligence_available": False,
            "provider": "PhishTank",
            "phishing_match": False,
        }

    try:
        lookup_url = _prepare_lookup_url(url)
    except ValueError:
        return {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "PhishTank",
            "phishing_match": False,
        }

    cache_key = lookup_url
    cached = _cache_get(cache_key)

    if cached is not None:
        return cached

    data = {
        "url": lookup_url,
        "format": "json",
    }

    app_key = os.getenv("PHISHTANK_APP_KEY", "").strip()

    if app_key:
        data["app_key"] = app_key

    response = None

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
            stream=True,
        )

        response.raise_for_status()

        payload = _read_bounded_json(response, MAX_PHISHTANK_RESPONSE_BYTES)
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

        _cache_set(cache_key, result, CACHE_TTL_SECONDS)
        return dict(result)

    except Exception:
        result = {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "PhishTank",
            "phishing_match": False,
        }

        _cache_set(cache_key, result, ERROR_CACHE_TTL_SECONDS)
        return dict(result)

    finally:
        if response is not None and hasattr(response, "close"):
            response.close()


def _check_urlhaus(url: str) -> dict:
    """Opt-in URLhaus (abuse.ch) check for malware/phishing distribution URLs."""
    if not _env_enabled("URLHAUS_ENABLED"):
        return {
            "reputation_status": "not_checked",
            "threat_intelligence_available": False,
            "provider": "URLhaus",
            "phishing_match": False,
        }

    try:
        lookup_url = _prepare_lookup_url(url)
    except ValueError:
        return {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "URLhaus",
            "phishing_match": False,
        }

    cache_key = f"urlhaus:{lookup_url}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    headers = {"Accept": "application/json"}
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if auth_key:
        headers["Auth-Key"] = auth_key

    response = None
    try:
        response = requests.post(
            URLHAUS_API_URL,
            data={"url": lookup_url},
            headers=headers,
            timeout=PROVIDER_TIMEOUT,
            allow_redirects=False,
            verify=True,
            stream=True,
        )
        response.raise_for_status()
        payload = _read_bounded_json(response, MAX_PROVIDER_RESPONSE_BYTES)
        query_status = str(payload.get("query_status", "")).lower()

        if query_status == "ok":
            url_status = str(payload.get("url_status", "")).lower()
            is_online = url_status == "online"
            result = {
                "reputation_status": "confirmed_phishing" if is_online else "unverified",
                "threat_intelligence_available": True,
                "provider": "URLhaus",
                "phishing_match": is_online,
                "verified": is_online,
                "valid": is_online,
                "threat_type": str(payload.get("threat", "")),
            }
        elif query_status in {"no_results", "invalid_url"}:
            result = {
                "reputation_status": "not_found",
                "threat_intelligence_available": True,
                "provider": "URLhaus",
                "phishing_match": False,
                "verified": False,
                "valid": False,
            }
        else:
            raise ValueError("Unexpected URLhaus status")

        _cache_set(cache_key, result, CACHE_TTL_SECONDS)
        return dict(result)
    except Exception:
        result = {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "URLhaus",
            "phishing_match": False,
        }
        _cache_set(cache_key, result, ERROR_CACHE_TTL_SECONDS)
        return dict(result)
    finally:
        if response is not None and hasattr(response, "close"):
            response.close()


def _refresh_openphish_feed() -> tuple[set, set, bool]:
    now = time.monotonic()
    with _openphish_lock:
        if now < _openphish_state["expires_at"]:
            return (
                _openphish_state["urls"],
                _openphish_state["hosts"],
                _openphish_state["available"],
            )

        response = None
        try:
            response = requests.get(
                OPENPHISH_FEED_URL,
                timeout=PROVIDER_TIMEOUT,
                allow_redirects=False,
                verify=True,
                stream=True,
            )
            response.raise_for_status()
            if hasattr(response, "iter_content"):
                raw_text = _read_bounded_bytes(
                    response, MAX_OPENPHISH_FEED_BYTES
                ).decode("utf-8", errors="ignore")
            else:
                raw_text = str(getattr(response, "text", ""))

            urls = set()
            hosts = set()
            for line in raw_text.splitlines():
                entry = line.strip()
                if not entry or not entry.startswith(("http://", "https://")):
                    continue
                urls.add(entry.rstrip("/").lower())
                host = (urlparse(entry).hostname or "").rstrip(".").lower()
                if host:
                    hosts.add(host)

            _openphish_state.update({
                "expires_at": now + OPENPHISH_FEED_TTL_SECONDS,
                "urls": urls,
                "hosts": hosts,
                "available": True,
            })
        except Exception:
            _openphish_state.update({
                "expires_at": now + ERROR_CACHE_TTL_SECONDS,
                "available": False,
            })
        finally:
            if response is not None and hasattr(response, "close"):
                response.close()

        return (
            _openphish_state["urls"],
            _openphish_state["hosts"],
            _openphish_state["available"],
        )


def _check_openphish(url: str) -> dict:
    """
    Opt-in OpenPhish community feed matched strictly locally in memory.

    The submitted URL is never transmitted to OpenPhish.
    """
    if not _env_enabled("OPENPHISH_ENABLED"):
        return {
            "reputation_status": "not_checked",
            "threat_intelligence_available": False,
            "provider": "OpenPhish",
            "phishing_match": False,
        }

    try:
        lookup_url = _prepare_lookup_url(url)
    except ValueError:
        return {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "OpenPhish",
            "phishing_match": False,
        }

    urls, hosts, available = _refresh_openphish_feed()
    if not available:
        return {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "OpenPhish",
            "phishing_match": False,
        }

    normalized_key = lookup_url.rstrip("/").lower()
    host = (urlparse(lookup_url).hostname or "").rstrip(".").lower()

    if normalized_key in urls:
        return {
            "reputation_status": "confirmed_phishing",
            "threat_intelligence_available": True,
            "provider": "OpenPhish",
            "phishing_match": True,
            "verified": True,
            "valid": True,
        }
    if host and host in hosts:
        return {
            "reputation_status": "unverified",
            "threat_intelligence_available": True,
            "provider": "OpenPhish",
            "phishing_match": False,
            "verified": False,
            "valid": True,
        }
    return {
        "reputation_status": "not_found",
        "threat_intelligence_available": True,
        "provider": "OpenPhish",
        "phishing_match": False,
        "verified": False,
        "valid": False,
    }


def _check_safe_browsing(url: str) -> dict:
    """Opt-in Google Safe Browsing v4 Lookup API check."""
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not _env_enabled("SAFE_BROWSING_ENABLED") or not api_key:
        return {
            "reputation_status": "not_checked",
            "threat_intelligence_available": False,
            "provider": "GoogleSafeBrowsing",
            "phishing_match": False,
        }

    try:
        lookup_url = _prepare_lookup_url(url)
    except ValueError:
        return {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "GoogleSafeBrowsing",
            "phishing_match": False,
        }

    cache_key = f"gsb:{lookup_url}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    body = {
        "client": {
            "clientId": "zeroday-phishing-detector",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": lookup_url}],
        },
    }

    response = None
    try:
        response = requests.post(
            SAFE_BROWSING_API_URL,
            params={"key": api_key},
            json=body,
            timeout=PROVIDER_TIMEOUT,
            allow_redirects=False,
            verify=True,
            stream=True,
        )
        response.raise_for_status()
        payload = _read_bounded_json(response, MAX_PROVIDER_RESPONSE_BYTES)
        matches = payload.get("matches") if isinstance(payload, dict) else None
        if isinstance(matches, list) and matches:
            threat_types = sorted({
                str(item.get("threatType", ""))
                for item in matches
                if isinstance(item, dict) and item.get("threatType")
            })
            result = {
                "reputation_status": "confirmed_phishing",
                "threat_intelligence_available": True,
                "provider": "GoogleSafeBrowsing",
                "phishing_match": True,
                "verified": True,
                "valid": True,
                "threat_types": threat_types,
            }
        else:
            result = {
                "reputation_status": "not_found",
                "threat_intelligence_available": True,
                "provider": "GoogleSafeBrowsing",
                "phishing_match": False,
                "verified": False,
                "valid": False,
            }

        _cache_set(cache_key, result, CACHE_TTL_SECONDS)
        return dict(result)
    except Exception:
        result = {
            "reputation_status": "unavailable",
            "threat_intelligence_available": False,
            "provider": "GoogleSafeBrowsing",
            "phishing_match": False,
        }
        _cache_set(cache_key, result, ERROR_CACHE_TTL_SECONDS)
        return dict(result)
    finally:
        if response is not None and hasattr(response, "close"):
            response.close()


def _parse_iso_datetime(value: str):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        normalized = value.strip().replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def _check_rdap_domain_age(hostname: str) -> dict:
    """
    Opt-in RDAP lookup measuring domain age and registration length.

    Only the registrable domain is sent — never URL paths, queries, or creds.
    """
    default = {
        "checked": False,
        "domain_age_days": None,
        "registration_length_days": None,
        "newly_registered_domain": False,
        "age_of_domain_uci": None,
        "domain_registration_length_uci": None,
    }
    if not _env_enabled("RDAP_ENABLED"):
        return default

    domain = _registrable_domain(hostname)
    if not domain or check_ip_address(domain) or not _SAFE_DOMAIN_RE.match(domain):
        return default

    cache_key = f"rdap:{domain}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    response = None
    try:
        response = requests.get(
            f"{RDAP_API_URL}{domain}",
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=PROVIDER_TIMEOUT,
            allow_redirects=False,
            verify=True,
            stream=True,
        )
        response.raise_for_status()
        payload = _read_bounded_json(response, MAX_PROVIDER_RESPONSE_BYTES)
        events = payload.get("events", []) if isinstance(payload, dict) else []

        registered_at = None
        expires_at = None
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).lower()
            dt = _parse_iso_datetime(event.get("eventDate", ""))
            if dt is None:
                continue
            if action == "registration":
                registered_at = dt
            elif action == "expiration":
                expires_at = dt

        now = datetime.now(timezone.utc)
        age_days = None
        reg_days = None
        if registered_at is not None:
            age_days = max(0, (now - registered_at).days)
        if registered_at is not None and expires_at is not None:
            reg_days = max(0, (expires_at - registered_at).days)

        info = {
            "checked": True,
            "domain_age_days": age_days,
            "registration_length_days": reg_days,
            "newly_registered_domain": bool(age_days is not None and age_days < 30),
            "age_of_domain_uci": (
                None if age_days is None else (1 if age_days >= 180 else -1)
            ),
            "domain_registration_length_uci": (
                None if reg_days is None else (1 if reg_days >= 365 else -1)
            ),
        }
        _cache_set(cache_key, info, RDAP_CACHE_TTL_SECONDS)
        return dict(info)
    except Exception:
        _cache_set(cache_key, default, ERROR_CACHE_TTL_SECONDS)
        return dict(default)
    finally:
        if response is not None and hasattr(response, "close"):
            response.close()


def _aggregate_reputation(provider_results: dict) -> dict:
    checked = {
        name: res
        for name, res in provider_results.items()
        if res.get("reputation_status") != "not_checked"
    }

    if not checked:
        return {
            "reputation_status": "not_checked",
            "threat_intelligence_available": False,
            "provider": "PhishTank",
            "phishing_match": False,
            "providers_checked": [],
        }

    providers_checked = list(checked.keys())
    provider_label = ", ".join(providers_checked)

    confirmed = [
        res for res in checked.values()
        if res.get("reputation_status") == "confirmed_phishing"
        and res.get("phishing_match") is True
    ]
    if confirmed:
        primary = confirmed[0]
        merged = {
            "reputation_status": "confirmed_phishing",
            "threat_intelligence_available": True,
            "provider": primary.get("provider", provider_label),
            "phishing_match": True,
            "verified": True,
            "valid": True,
            "providers_checked": providers_checked,
        }
        if "phish_id" in primary:
            merged["phish_id"] = primary["phish_id"]
        if "threat_types" in primary:
            merged["threat_types"] = primary["threat_types"]
        return merged

    available = [
        res for res in checked.values()
        if res.get("threat_intelligence_available") is True
    ]
    unverified = [
        res for res in checked.values()
        if res.get("reputation_status") == "unverified"
    ]
    if unverified:
        return {
            "reputation_status": "unverified",
            "threat_intelligence_available": True,
            "provider": provider_label,
            "phishing_match": False,
            "verified": False,
            "valid": any(res.get("valid") for res in unverified),
            "providers_checked": providers_checked,
        }

    if available:
        return {
            "reputation_status": "not_found",
            "threat_intelligence_available": True,
            "provider": provider_label,
            "phishing_match": False,
            "verified": False,
            "valid": False,
            "providers_checked": providers_checked,
        }

    return {
        "reputation_status": "unavailable",
        "threat_intelligence_available": False,
        "provider": provider_label,
        "phishing_match": False,
        "providers_checked": providers_checked,
    }


def analyze_threat_intelligence(url):
    """
    Combine zero-day local threat indicators with optional external feeds
    (PhishTank, URLhaus, OpenPhish local feed, Google Safe Browsing, RDAP).

    All external integrations are opt-in and disabled by default.
    A feed miss does not prove that a URL is legitimate.
    """

    if not isinstance(url, str):
        url = ""

    url = url.strip()

    empty_result = {
        "threat_intelligence_available": False,
        "reputation_status": "unavailable",
        "provider": "PhishTank",
        "providers_checked": [],
        "provider_results": {},
        "phishing_match": False,
        "suspicious_keyword_count": 0,
        "suspicious_keywords": [],
        "keyword_categories": {},
        "suspicious_tld": False,
        "tld": "",
        "abused_hosting_platform": False,
        "ip_based_url": False,
        "domain_length": 0,
        "hostname_entropy": 0.0,
        "path_entropy": 0.0,
        "digit_ratio": 0.0,
        "homograph_detected": False,
        "mixed_script_detected": False,
        "embedded_url_detected": False,
        "suspicious_download_extension": False,
        "domain_age_info": {
            "checked": False,
            "domain_age_days": None,
            "registration_length_days": None,
            "newly_registered_domain": False,
        },
        "threat_indicators": [],
        "threat_score": 0,
        "threat_level": "low",
    }

    if not url:
        return empty_result

    raw_for_script = url
    try:
        url = ensure_http_scheme(url, default_scheme="https")
    except ValueError:
        return empty_result

    try:
        parsed = urlparse(url)
        _ = parsed.port
    except (ValueError, TypeError):
        return empty_result

    hostname = (parsed.hostname or "").rstrip(".").lower()
    raw_parsed = urlparse(raw_for_script if "://" in raw_for_script else f"https://{raw_for_script}")
    raw_hostname = (raw_parsed.hostname or hostname).rstrip(".")
    registrable = _registrable_domain(hostname)
    registrable_label = registrable.split(".")[0] if registrable else ""
    path = parsed.path or ""
    query = parsed.query or ""
    full_url = url.lower()

    result = dict(empty_result)
    result.update({
        "reputation_status": "not_checked",
        "domain_length": len(hostname),
        "provider_results": {},
        "providers_checked": [],
        "suspicious_keywords": [],
        "keyword_categories": {},
        "threat_indicators": [],
        "domain_age_info": {
            "checked": False,
            "domain_age_days": None,
            "registration_length_days": None,
            "newly_registered_domain": False,
        },
    })

    # IP-based URL
    if check_ip_address(hostname):
        result["ip_based_url"] = True
        result["threat_indicators"].append(
            "URL uses an IP address instead of a domain"
        )
        result["threat_score"] += 20

    # Suspicious keywords (flat + categorized)
    detected_keywords = list(dict.fromkeys(
        keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in full_url
    ))
    categories = {}
    for category, words in KEYWORD_CATEGORIES.items():
        hits = sorted(word for word in words if word in full_url)
        if hits:
            categories[category] = hits

    result["suspicious_keywords"] = detected_keywords
    result["suspicious_keyword_count"] = len(detected_keywords)
    result["keyword_categories"] = categories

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

    if "urgency" in categories and (
        "credential" in categories or "finance" in categories or "account_recovery" in categories
    ):
        result["threat_score"] += 10
        result["threat_indicators"].append(
            "Urgency language combined with credential or account lure"
        )

    # TLD & abused hosting indicators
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

    if any(hostname.endswith(suffix) for suffix in ABUSED_HOSTING_SUFFIXES):
        result["abused_hosting_platform"] = True
        result["threat_score"] += 10
        result["threat_indicators"].append(
            "Hostname uses a free-hosting or tunneling platform frequently abused in phishing"
        )

    # Entropy / DGA indicators (evaluate registrable and subdomain labels so
    # randomized hosts on free platforms like *.trycloudflare.com are caught).
    candidate_labels = [
        label
        for label in hostname.split(".")[:-1]
        if label and label != "www"
    ]
    if not candidate_labels and registrable_label:
        candidate_labels = [registrable_label]

    scored_label = (
        max(candidate_labels, key=_shannon_entropy)
        if candidate_labels
        else registrable_label
    )
    hostname_entropy = round(_shannon_entropy(scored_label), 3)
    path_entropy = round(_shannon_entropy(path.strip("/")), 3)
    alpha_num = [ch for ch in scored_label if ch.isalnum()]
    digit_ratio = round(
        sum(ch.isdigit() for ch in alpha_num) / len(alpha_num), 3
    ) if alpha_num else 0.0

    result["hostname_entropy"] = hostname_entropy
    result["path_entropy"] = path_entropy
    result["digit_ratio"] = digit_ratio

    if len(scored_label) >= 12 and hostname_entropy >= 3.6:
        result["threat_score"] += 10
        result["threat_indicators"].append(
            "Domain label exhibits high randomness (possible DGA or obfuscated host)"
        )
    elif len(scored_label) >= 8 and digit_ratio >= 0.35:
        result["threat_score"] += 5
        result["threat_indicators"].append(
            "Domain label contains an unusually high ratio of digits"
        )

    # Mixed-script / homograph & punycode detection
    script_info = _detect_scripts(raw_hostname)
    result["homograph_detected"] = script_info["homograph_detected"]
    result["mixed_script_detected"] = script_info["mixed_script"]

    if script_info["mixed_script"]:
        result["threat_score"] += 20
        result["threat_indicators"].append(
            "Mixed Unicode scripts detected in hostname (possible homograph attack)"
        )
    elif script_info["punycode"]:
        result["threat_score"] += 10
        result["threat_indicators"].append(
            "Punycode (IDN) hostname detected; verify displayed characters carefully"
        )

    # Embedded URL / open-redirect lure
    decoded_tail = unquote(f"{path}?{query}") if (path or query) else ""
    if query and (_EMBEDDED_URL_RE.search(query) or _EMBEDDED_URL_RE.search(decoded_tail.split("?", 1)[-1])):
        result["embedded_url_detected"] = True
        result["threat_score"] += 10
        result["threat_indicators"].append(
            "Embedded URL detected inside query parameters (possible open-redirect lure)"
        )

    # Suspicious download lure extension
    path_lower = path.lower()
    if any(path_lower.endswith(ext) for ext in SUSPICIOUS_DOWNLOAD_EXTENSIONS):
        result["suspicious_download_extension"] = True
        result["threat_score"] += 10
        result["threat_indicators"].append(
            "URL path points directly to an executable or archive download"
        )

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

    # HTTPS informational note
    if parsed.scheme == "https":
        result["threat_indicators"].append(
            "HTTPS is present; encryption alone does not establish trust"
        )

    # Opt-in RDAP domain age check
    rdap_info = _check_rdap_domain_age(hostname)
    result["domain_age_info"] = rdap_info
    if rdap_info.get("checked") and rdap_info.get("domain_age_days") is not None:
        age_days = rdap_info["domain_age_days"]
        if age_days < 30:
            result["threat_score"] += 20
            result["threat_indicators"].append(
                f"Domain is newly registered ({age_days} day(s) old)"
            )
        elif age_days < 90:
            result["threat_score"] += 10
            result["threat_indicators"].append(
                f"Domain was registered recently ({age_days} day(s) old)"
            )

    # Check local worldwide phishing hash index (100% offline, privacy-safe).
    # Keep live provider status semantics intact when the local index misses.
    local_feed_result = _check_local_worldwide_feed(url)

    # Opt-in external reputation checks
    provider_results = {
        "LocalWorldwideFeed": local_feed_result,
        "PhishTank": _check_phishtank(url),
        "URLhaus": _check_urlhaus(url),
        "OpenPhish": _check_openphish(url),
        "GoogleSafeBrowsing": _check_safe_browsing(url),
    }
    result["provider_results"] = provider_results
    result["local_feed_status"] = local_feed_result.get("reputation_status", "not_checked")
    result["local_feed_entries"] = int(local_feed_result.get("entries", 0))

    live_results = {
        name: res for name, res in provider_results.items() if name != "LocalWorldwideFeed"
    }
    if local_feed_result.get("reputation_status") == "confirmed_phishing":
        reputation = {
            "reputation_status": "confirmed_phishing",
            "threat_intelligence_available": True,
            "provider": "LocalWorldwideFeed",
            "phishing_match": True,
            "verified": True,
            "valid": True,
            "providers_checked": ["LocalWorldwideFeed"] + [
                name for name, res in live_results.items() if res.get("reputation_status") != "not_checked"
            ],
        }
    else:
        reputation = _aggregate_reputation(live_results)
    result.update(reputation)

    if reputation["reputation_status"] == "confirmed_phishing":
        result["threat_score"] = 100
        matched_provider = reputation.get("provider", "external threat feed")
        if matched_provider == "PhishTank":
            result["threat_indicators"].append(
                "URL exactly matches a verified and online PhishTank phishing record"
            )
        elif matched_provider == "LocalWorldwideFeed":
            result["threat_indicators"].append(
                f"URL matches an active phishing record in the local worldwide feed ({result['local_feed_entries']:,} indicators)"
            )
        else:
            result["threat_indicators"].append(
                f"URL matches a confirmed threat record from {matched_provider}"
            )

    result["threat_score"] = min(max(result["threat_score"], 0), 100)

    if result["threat_score"] >= 50:
        result["threat_level"] = "high"
    elif result["threat_score"] >= 25:
        result["threat_level"] = "medium"
    else:
        result["threat_level"] = "low"

    return result
