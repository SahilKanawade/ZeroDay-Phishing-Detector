
import socket
import re
import time
from urllib.parse import (
    urljoin,
    urlparse,
    urlsplit,
    urlunsplit,
    parse_qsl,
    urlencode,
)

import requests
from bs4 import BeautifulSoup

from backend.app.services.pinned_transport import (
    PinnedIPAdapter,
    resolve_public_addresses,
)


REQUEST_TIMEOUT = 8
FETCH_TOTAL_TIMEOUT = 20
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
MAX_URL_LENGTH = 4096

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}

USER_AGENT = (
    "Mozilla/5.0 "
    "(Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 "
    "(KHTML, like Gecko) "
    "Chrome/140.0 Safari/537.36"
)


# ==========================================================
# 1. URL SANITIZATION
# ==========================================================

def sanitize_url(url):
    """Remove credentials, query values and fragments from output."""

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


def get_hostname(url):
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except (ValueError, TypeError):
        return ""


def safe_urljoin(base_url, reference):
    """Safely resolve a possibly malformed HTML URL reference."""

    if not isinstance(base_url, str) or not isinstance(reference, str):
        return None

    try:
        return urljoin(base_url, reference)
    except (ValueError, TypeError, UnicodeError):
        return None


# ==========================================================
# 2. URL AND NETWORK VALIDATION
# ==========================================================

def validate_target_url(url):
    """
    Only allow public HTTP/HTTPS destinations.

    Every redirect destination is validated independently.
    All resolved IP addresses must be globally routable.
    """

    try:
        if not isinstance(url, str) or not url:
            return False, "Invalid URL"

        if len(url) > MAX_URL_LENGTH:
            return False, "URL exceeds maximum length"

        if any(ord(char) < 32 or ord(char) == 127 for char in url):
            return False, "URL contains control characters"

        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()

        if scheme not in ALLOWED_SCHEMES:
            return False, "Only HTTP and HTTPS URLs are allowed"

        if not parsed.hostname:
            return False, "URL does not contain a valid hostname"

        if parsed.username is not None or parsed.password is not None:
            return False, "URLs containing credentials are not allowed"

        hostname = parsed.hostname.rstrip(".").lower()

        if (
            hostname == "localhost"
            or hostname.endswith(".localhost")
            or hostname.endswith(".local")
            or hostname.endswith(".internal")
        ):
            return False, "Local and internal hostnames are blocked"

        try:
            port = parsed.port
        except ValueError:
            return False, "Invalid URL port"

        if port is not None and port not in ALLOWED_PORTS:
            return False, "This destination port is not allowed"

        destination_port = port or (
            443 if scheme == "https" else 80
        )

        try:
            resolve_public_addresses(hostname, destination_port)
        except ValueError as exc:
            return False, str(exc)

        return True, None

    except (ValueError, TypeError):
        return False, "Invalid URL"


# ==========================================================
# 3. REDIRECT INTELLIGENCE
# ==========================================================

def build_redirect_metadata(chain):
    """Create sanitized redirect evidence."""

    safe_chain = [
        sanitize_url(item)
        for item in chain
    ]

    hostnames = [
        get_hostname(item)
        for item in chain
    ]

    unique_hostnames = list(dict.fromkeys(
        hostname for hostname in hostnames if hostname
    ))

    return {
        "redirect_chain": safe_chain,
        "redirect_count": max(len(chain) - 1, 0),
        "redirect_hostnames": unique_hostnames,
        "redirect_domain_changed": len(unique_hostnames) > 1,
        "redirect_chain_complete": True,
    }


# ==========================================================
# 4. PINNED CONNECTION SESSION
# ==========================================================

def create_pinned_session(url):
    """
    Create a session whose HTTP/HTTPS connections use a validated IP.

    The original URL hostname remains unchanged. This preserves:
    - HTTP Host header behavior
    - HTTPS SNI hostname
    - HTTPS certificate hostname verification

    Environment proxies are disabled.
    """

    parsed = urlsplit(url)

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname

    if scheme not in ALLOWED_SCHEMES or not hostname:
        raise ValueError("Unsupported connection URL")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid connection port") from exc

    port = port or (443 if scheme == "https" else 80)

    addresses = resolve_public_addresses(hostname, port)

    if not addresses:
        raise ValueError("No validated destination IP addresses")

    session = requests.Session()
    session.trust_env = False

    adapter = PinnedIPAdapter(addresses[0])
    session.mount(f"{scheme}://", adapter)

    return session


# ==========================================================
# 5. SAFE WEBPAGE FETCHING
# ==========================================================

def fetch_webpage(url):
    """
    Fetch a webpage with manual redirects and DNS-pinned connections.

    A best-effort total time budget is shared by validation, redirects,
    requests, and response streaming. Synchronous DNS resolution and a
    socket read already in progress cannot be forcibly interrupted, so
    FETCH_TOTAL_TIMEOUT is not a hard wall-clock guarantee.
    """

    if not isinstance(url, str) or not url.strip():
        return None

    current_url = url.strip()

    if not re.match(r"^https?://", current_url, re.IGNORECASE):
        current_url = "https://" + current_url

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml",
    }

    visited_urls = set()
    redirect_chain = []
    deadline = time.monotonic() + FETCH_TOTAL_TIMEOUT

    def remaining_time():
        return deadline - time.monotonic()

    for redirect_number in range(MAX_REDIRECTS + 1):

        if remaining_time() <= 0:
            return None

        is_valid, error = validate_target_url(current_url)

        if not is_valid or remaining_time() <= 0:
            return None

        try:
            parsed = urlsplit(current_url)

            if parsed.scheme.lower() not in ALLOWED_SCHEMES:
                return None

            if not parsed.hostname:
                return None

            if parsed.username is not None or parsed.password is not None:
                return None

        except (ValueError, TypeError):
            return None

        loop_key = current_url.strip()

        if loop_key in visited_urls:
            return None

        visited_urls.add(loop_key)
        redirect_chain.append(current_url)

        session = None

        try:
            session = create_pinned_session(current_url)

            remaining = remaining_time()
            if remaining <= 0:
                session.close()
                return None

            response = session.get(
                current_url,
                headers=headers,
                timeout=(min(4, remaining), min(REQUEST_TIMEOUT, remaining)),
                allow_redirects=False,
                stream=True,
            )

        except (requests.RequestException, ValueError, OSError):
            if session is not None:
                session.close()
            return None

        if remaining_time() <= 0:
            response.close()
            session.close()
            return None

        # --------------------------------------------------
        # REDIRECT
        # --------------------------------------------------

        if response.status_code in REDIRECT_STATUSES:

            location = response.headers.get("Location")

            response.close()
            session.close()

            if not location:
                return None

            if redirect_number >= MAX_REDIRECTS:
                return None

            next_url = safe_urljoin(current_url, location)

            if not next_url:
                return None

            try:
                next_parsed = urlsplit(next_url)
            except (ValueError, TypeError):
                return None

            if next_parsed.scheme.lower() not in ALLOWED_SCHEMES:
                return None

            if not next_parsed.hostname:
                return None

            if next_parsed.username is not None or next_parsed.password is not None:
                return None

            if remaining_time() <= 0:
                return None

            current_url = next_url
            continue

        # --------------------------------------------------
        # RESPONSE SIZE
        # --------------------------------------------------

        content_length = response.headers.get("Content-Length")

        if content_length:
            try:
                parsed_length = int(content_length)

                if parsed_length < 0 or parsed_length > MAX_RESPONSE_BYTES:
                    response.close()
                    session.close()
                    return None

            except ValueError:
                response.close()
                session.close()
                return None

        body = bytearray()

        try:
            for chunk in response.iter_content(chunk_size=16384):

                if remaining_time() <= 0:
                    response.close()
                    session.close()
                    return None

                if not chunk:
                    continue

                body.extend(chunk)

                if len(body) > MAX_RESPONSE_BYTES:
                    response.close()
                    session.close()
                    return None

        except requests.RequestException:
            response.close()
            session.close()
            return None

        if remaining_time() <= 0:
            response.close()
            session.close()
            return None

        response._content = bytes(body)
        response._content_consumed = True

        metadata = build_redirect_metadata(redirect_chain)

        response._redirect_chain = metadata["redirect_chain"]
        response._redirect_count = metadata["redirect_count"]
        response._redirect_hostnames = metadata["redirect_hostnames"]
        response._redirect_domain_changed = metadata["redirect_domain_changed"]
        response._redirect_chain_complete = True

        session.close()

        return response

    return None


# ==========================================================
# 6. EXTERNAL URL CHECK
# ==========================================================

def is_external_url(resource_url, page_hostname):

    if not resource_url:
        return False

    try:
        parsed = urlparse(resource_url)

        resource_hostname = (
            parsed.hostname or ""
        ).lower().rstrip(".")

        if not resource_hostname:
            return False

        return resource_hostname != page_hostname.lower().rstrip(".")

    except (ValueError, TypeError):
        return False


# ==========================================================
# 7. DEFAULT RESULT
# ==========================================================

def create_default_result():

    return {
        "page_reachable": False,
        "html_analyzed": False,
        "analysis_status": "not_analyzed",

        "tls_measured": False,
        "tls_verified": False,

        "status_code": None,
        "final_url": None,
        "content_type": None,

        "redirect_chain": [],
        "redirect_count": 0,
        "redirect_hostnames": [],
        "redirect_domain_changed": False,
        "redirect_chain_complete": False,

        "page_title": "",

        "forms": 0,
        "password_inputs": 0,
        "external_form_actions": 0,
        "email_form_actions": 0,

        "total_anchors": 0,
        "anchors_measured": False,
        "external_links": 0,
        "internal_links": 0,

        "total_resources": 0,
        "resources_measured": False,
        "tagged_resources_measured": False,
        "external_resources": 0,
        "internal_resources": 0,

        "images": 0,
        "external_images": 0,

        "scripts": 0,
        "external_scripts": 0,

        "stylesheets": 0,
        "external_stylesheets": 0,

        "iframe_count": 0,
        "hidden_elements": 0,
        "favicon_present": False,
        "favicon_external": False,
        "favicon_measured": False,

        "onmouseover_present": False,
        "rightclick_blocking": False,
        "popup_behavior": False,
        "suspicious_javascript": False,

        "request_url_external_percentage": 0.0,
        "anchor_external_percentage": 0.0,
        "links_in_tags_external_percentage": 0.0,

        "html_analysis_error": None,
    }


# ==========================================================
# 8. HTML ANALYSIS
# ==========================================================

def analyze_html(url):

    result = create_default_result()

    response = fetch_webpage(url)

    if response is None:
        result["html_analysis_error"] = (
            "Unable to fetch webpage or destination was blocked"
        )
        result["analysis_status"] = "fetch_failed"
        return result

    # A returned HTTPS response means Requests completed TLS
    # certificate and hostname verification using its defaults.
    # HTTP has no TLS certificate to verify.
    response_scheme = urlsplit(response.url).scheme.lower()

    result["tls_measured"] = True
    result["tls_verified"] = response_scheme == "https"

    result["page_reachable"] = True
    result["status_code"] = response.status_code

    result["final_url"] = sanitize_url(response.url)

    result["content_type"] = response.headers.get(
        "Content-Type",
        "",
    )

    result["redirect_chain"] = getattr(
        response, "_redirect_chain", []
    )
    result["redirect_count"] = getattr(
        response, "_redirect_count", 0
    )
    result["redirect_hostnames"] = getattr(
        response, "_redirect_hostnames", []
    )
    result["redirect_domain_changed"] = getattr(
        response, "_redirect_domain_changed", False
    )
    result["redirect_chain_complete"] = getattr(
        response, "_redirect_chain_complete", False
    )

    # --------------------------------------------------
    # HTTP STATUS
    # --------------------------------------------------

    if not 200 <= response.status_code < 300:

        result["html_analysis_error"] = (
            f"HTTP error: {response.status_code}"
        )
        result["analysis_status"] = "http_error"
        return result

    # --------------------------------------------------
    # CONTENT TYPE
    # --------------------------------------------------

    content_type = result["content_type"].lower()

    if "text/html" not in content_type:

        result["html_analysis_error"] = "Response is not HTML"
        result["analysis_status"] = "not_html"
        return result

    # --------------------------------------------------
    # PARSE HTML
    # --------------------------------------------------

    try:
        page_html = response.text

        soup = BeautifulSoup(
            page_html,
            "html.parser",
        )

    except Exception:
        result["html_analysis_error"] = (
            "Unable to parse HTML response"
        )
        result["analysis_status"] = "parse_error"
        return result

    parsed_page_url = urlparse(response.url)

    page_hostname = (
        parsed_page_url.hostname or ""
    ).lower().rstrip(".")

    page_html_lower = page_html.lower()

    # --------------------------------------------------
    # TITLE
    # --------------------------------------------------

    title = soup.find("title")

    if title:
        result["page_title"] = title.get_text(strip=True)

    # --------------------------------------------------
    # FORMS
    # --------------------------------------------------

    forms = soup.find_all("form")
    result["forms"] = len(forms)

    password_inputs = soup.find_all(
        "input",
        attrs={"type": "password"},
    )
    result["password_inputs"] = len(password_inputs)

    for form in forms:

        action = form.get("action")

        if not action:
            continue

        action_lower = action.strip().lower()

        if action_lower.startswith("mailto:"):
            result["email_form_actions"] += 1
            continue

        absolute_url = safe_urljoin(response.url, action)

        if not absolute_url:
            continue

        try:
            parsed_action = urlparse(absolute_url)
        except (ValueError, TypeError):
            continue

        action_hostname = (
            parsed_action.hostname or ""
        ).lower().rstrip(".")

        if action_hostname and action_hostname != page_hostname:
            result["external_form_actions"] += 1

    # --------------------------------------------------
    # ANCHORS
    # --------------------------------------------------

    anchors = soup.find_all("a")
    result["total_anchors"] = len(anchors)

    for anchor in anchors:

        href = anchor.get("href")

        if not href:
            continue

        href_lower = href.strip().lower()

        if href_lower.startswith((
            "#", "javascript:", "mailto:", "tel:", "data:"
        )):
            continue

        absolute_url = safe_urljoin(response.url, href)

        if not absolute_url:
            continue

        try:
            parsed_link = urlparse(absolute_url)
        except (ValueError, TypeError):
            continue

        link_hostname = (
            parsed_link.hostname or ""
        ).lower().rstrip(".")

        if not link_hostname:
            continue

        if link_hostname == page_hostname:
            result["internal_links"] += 1
        else:
            result["external_links"] += 1

    valid_anchors = (
        result["internal_links"] + result["external_links"]
    )

    result["anchors_measured"] = valid_anchors > 0

    if valid_anchors:
        result["anchor_external_percentage"] = (
            result["external_links"] / valid_anchors * 100
        )

    # --------------------------------------------------
    # IMAGES
    # --------------------------------------------------

    images = soup.find_all("img")
    result["images"] = len(images)

    for image in images:

        src = image.get("src")

        if not src:
            continue

        absolute_url = safe_urljoin(response.url, src)

        if not absolute_url:
            continue

        if is_external_url(absolute_url, page_hostname):
            result["external_images"] += 1

    # --------------------------------------------------
    # SCRIPTS
    # --------------------------------------------------

    scripts = soup.find_all("script")
    result["scripts"] = len(scripts)

    for script in scripts:

        src = script.get("src")

        if not src:
            continue

        absolute_url = safe_urljoin(response.url, src)

        if not absolute_url:
            continue

        if is_external_url(absolute_url, page_hostname):
            result["external_scripts"] += 1

    # --------------------------------------------------
    # STYLESHEETS
    # --------------------------------------------------

    stylesheet_links = soup.find_all(
        "link",
        attrs={
            "rel": lambda value:
            value and "stylesheet" in [
                item.lower()
                for item in (
                    value if isinstance(value, list)
                    else value.split()
                )
            ],
        },
    )

    result["stylesheets"] = len(stylesheet_links)

    for stylesheet in stylesheet_links:

        href = stylesheet.get("href")

        if not href:
            continue

        absolute_url = safe_urljoin(response.url, href)

        if not absolute_url:
            continue

        if is_external_url(absolute_url, page_hostname):
            result["external_stylesheets"] += 1

    # --------------------------------------------------
    # RESOURCE STATISTICS
    # --------------------------------------------------

    total_resources = (
        result["images"]
        + result["scripts"]
        + result["stylesheets"]
    )

    external_resources = (
        result["external_images"]
        + result["external_scripts"]
        + result["external_stylesheets"]
    )

    result["total_resources"] = total_resources
    result["external_resources"] = external_resources

    result["internal_resources"] = max(
        total_resources - external_resources,
        0,
    )

    result["resources_measured"] = total_resources > 0

    if total_resources:
        result["request_url_external_percentage"] = (
            external_resources / total_resources * 100
        )

    # --------------------------------------------------
    # LINKS IN TAGS
    # --------------------------------------------------

    tagged_resources = (
        soup.find_all("script")
        + soup.find_all("link")
        + soup.find_all("meta")
    )

    external_tagged_resources = 0
    valid_tagged_resources = 0

    for tag in tagged_resources:

        resource_url = (
            tag.get("src")
            or tag.get("href")
            or tag.get("content")
        )

        if not resource_url:
            continue

        absolute_url = safe_urljoin(response.url, resource_url)

        if not absolute_url:
            continue

        try:
            parsed_resource = urlparse(absolute_url)
        except (ValueError, TypeError):
            continue

        resource_hostname = (
            parsed_resource.hostname or ""
        ).lower().rstrip(".")

        if not resource_hostname:
            continue

        valid_tagged_resources += 1

        if resource_hostname != page_hostname:
            external_tagged_resources += 1

    result["tagged_resources_measured"] = valid_tagged_resources > 0

    if valid_tagged_resources:
        result["links_in_tags_external_percentage"] = (
            external_tagged_resources
            / valid_tagged_resources
            * 100
        )

    # --------------------------------------------------
    # IFRAMES
    # --------------------------------------------------

    result["iframe_count"] = len(soup.find_all("iframe"))

    # --------------------------------------------------
    # FAVICON
    # --------------------------------------------------

    for link in soup.find_all("link"):

        rel = link.get("rel", [])

        if isinstance(rel, str):
            rel = rel.split()

        rel_values = [
            str(item).lower()
            for item in rel
        ]

        if "icon" not in rel_values:
            continue

        result["favicon_present"] = True

        icon_href = link.get("href")

        if not icon_href:
            continue

        absolute_icon_url = safe_urljoin(
            response.url,
            icon_href,
        )

        if not absolute_icon_url:
            continue

        try:
            icon_hostname = (
                urlparse(absolute_icon_url).hostname or ""
            ).lower().rstrip(".")
        except (ValueError, TypeError):
            continue

        if not icon_hostname or not page_hostname:
            continue

        result["favicon_external"] = (
            icon_hostname != page_hostname
        )
        result["favicon_measured"] = True
        break

    # --------------------------------------------------
    # ONMOUSEOVER
    # --------------------------------------------------

    result["onmouseover_present"] = any(
        element.has_attr("onmouseover")
        for element in soup.find_all()
    )

    # --------------------------------------------------
    # RIGHT-CLICK BLOCKING
    # --------------------------------------------------

    rightclick_patterns = [
        "oncontextmenu",
        "contextmenu",
        "event.button == 2",
        "event.button==2",
        "event.which == 3",
        "event.which==3",
    ]

    result["rightclick_blocking"] = any(
        pattern in page_html_lower
        for pattern in rightclick_patterns
    )

    # --------------------------------------------------
    # POPUP BEHAVIOR
    # --------------------------------------------------

    popup_patterns = [
        "window.open(",
        "window.open (",
        "showmodaldialog",
    ]

    result["popup_behavior"] = any(
        pattern in page_html_lower
        for pattern in popup_patterns
    )

    # --------------------------------------------------
    # HIDDEN ELEMENTS
    # --------------------------------------------------

    result["hidden_elements"] = len(
        soup.find_all(attrs={"type": "hidden"})
    )

    # --------------------------------------------------
    # SUSPICIOUS JAVASCRIPT
    # --------------------------------------------------

    suspicious_js_patterns = [
        "eval(",
        "unescape(",
        "fromcharcode(",
        "document.write(",
    ]

    result["suspicious_javascript"] = any(
        pattern in page_html_lower
        for pattern in suspicious_js_patterns
    )

    result["html_analyzed"] = True
    result["analysis_status"] = "analyzed"

    return result
