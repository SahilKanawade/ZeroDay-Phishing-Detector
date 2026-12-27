import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


MAX_URL_LENGTH = 4096
ALLOWED_SCHEMES = {"http", "https"}

_EXPLICIT_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")


def has_disallowed_scheme(url: str) -> bool:
    """Return True if input starts with a non-HTTP(S) scheme."""
    match = _EXPLICIT_SCHEME_RE.match(url)
    if not match:
        return False

    scheme = match.group(1).lower()
    if scheme in ALLOWED_SCHEMES:
        return False

    # Distinguish host:port (e.g. "localhost:8000", "example.com:8080/path")
    # from explicit schemes (e.g. "ftp://", "javascript:", "file://", "data:").
    rest = url[match.end():]
    if rest.startswith("//"):
        return True

    if re.match(r"^\d{1,5}(?:[/?#]|$)", rest):
        return False

    return scheme in {
        "javascript",
        "data",
        "vbscript",
        "file",
        "ftp",
        "ftps",
        "mailto",
        "tel",
        "blob",
        "about",
        "ws",
        "wss",
        "gopher",
        "dict",
        "ldap",
        "ldaps",
    }


def ensure_http_scheme(url: str, default_scheme: str = "https") -> str:
    """Ensure a URL uses http/https, rejecting other explicit schemes."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty")

    if len(cleaned) > MAX_URL_LENGTH:
        raise ValueError("URL exceeds the maximum allowed length")

    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError("URL contains control characters")

    if has_disallowed_scheme(cleaned):
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        if default_scheme not in ALLOWED_SCHEMES:
            raise ValueError("Unsupported default scheme")
        cleaned = f"{default_scheme}://{cleaned}"

    return cleaned


def sanitize_url(url: str) -> str:
    """
    Strip credentials, query values, and fragments from a URL.

    Never exposes submitted usernames, passwords, query values,
    or fragments.
    """
    try:
        parsed = urlsplit(str(url))
        hostname = parsed.hostname or ""

        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"

        try:
            port = parsed.port
        except ValueError:
            return "[INVALID_URL]"

        netloc = hostname
        if port is not None:
            netloc = f"{netloc}:{port}"

        query = urlencode([
            (key, "[REDACTED]")
            for key, _ in parse_qsl(
                parsed.query,
                keep_blank_values=True,
                max_num_fields=100,
            )
        ])

        return urlunsplit((
            parsed.scheme.lower(),
            netloc,
            parsed.path,
            query,
            "[REDACTED]" if parsed.fragment else "",
        ))

    except (ValueError, TypeError):
        return "[INVALID_URL]"


def sanitize_url_for_reputation(url: str, include_query: bool = False) -> str:
    """
    Build a privacy-preserving URL for external reputation lookups.

    Credentials and fragments are always stripped. Query strings are
    stripped by default unless explicitly enabled.
    """
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES or not parsed.hostname:
        raise ValueError("Only HTTP and HTTPS URLs can be checked")

    hostname = parsed.hostname.rstrip(".").lower()
    try:
        ipaddress.ip_address(hostname)
        normalized_hostname = hostname
    except ValueError:
        try:
            normalized_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise ValueError("Invalid internationalized hostname") from error

    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid URL port") from error

    if ":" in normalized_hostname and not normalized_hostname.startswith("["):
        normalized_hostname = f"[{normalized_hostname}]"

    netloc = normalized_hostname
    if port is not None and not (
        (scheme == "http" and port == 80)
        or (scheme == "https" and port == 443)
    ):
        netloc = f"{netloc}:{port}"

    query = parsed.query if include_query else ""

    return urlunsplit((scheme, netloc, parsed.path, query, ""))


def canonicalize_redirect_key(url: str) -> str:
    """Return a normalized key for redirect loop detection."""
    try:
        parsed = urlsplit(url.strip())
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").rstrip(".").lower()
        if not scheme or not hostname:
            return url.strip()

        try:
            port = parsed.port
        except ValueError:
            return url.strip()

        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"

        netloc = hostname
        if port is not None and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
        ):
            netloc = f"{netloc}:{port}"

        path = parsed.path or "/"
        return urlunsplit((scheme, netloc, path, parsed.query, ""))
    except (ValueError, TypeError):
        return str(url).strip()
