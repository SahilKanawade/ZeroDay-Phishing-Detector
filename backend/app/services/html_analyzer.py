
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup


REQUEST_TIMEOUT = 8
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5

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
# 1. URL AND NETWORK VALIDATION
# ==========================================================

def validate_target_url(url: str):
    """
    Validate a URL before making an outbound request.

    Only public HTTP/HTTPS destinations are accepted.
    """

    try:
        parsed = urlparse(url)

        if parsed.scheme.lower() not in ALLOWED_SCHEMES:
            return False, "Only HTTP and HTTPS URLs are allowed"

        if not parsed.hostname:
            return False, "URL does not contain a valid hostname"

        if parsed.username or parsed.password:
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

        if not port:
            port = 443 if parsed.scheme.lower() == "https" else 80

        # Check literal IP addresses directly.
        try:
            addresses = {ipaddress.ip_address(hostname)}
        except ValueError:
            # Otherwise resolve the hostname.
            try:
                records = socket.getaddrinfo(
                    hostname,
                    port,
                    type=socket.SOCK_STREAM
                )

                addresses = {
                    ipaddress.ip_address(record[4][0])
                    for record in records
                }

            except (socket.gaierror, OSError):
                return False, "Hostname could not be resolved"

        if not addresses:
            return False, "No destination IP addresses found"

        # Reject the hostname if ANY resolved address is non-public.
        for address in addresses:
            if not address.is_global:
                return False, "Non-public network destinations are blocked"

        return True, None

    except (ValueError, TypeError):
        return False, "Invalid URL"


# ==========================================================
# 2. SAFE WEBPAGE FETCHING
# ==========================================================

def fetch_webpage(url: str):
    """
    Fetch a webpage with:
    - URL validation
    - Manual redirect handling
    - Destination validation at every redirect
    - Response-size limit
    - Request timeout
    """

    if not isinstance(url, str) or not url.strip():
        return None

    current_url = url.strip()

    if not current_url.startswith(("http://", "https://")):
        current_url = "https://" + current_url

    session = requests.Session()

    # Do not inherit environment proxy configuration.
    session.trust_env = False

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml"
    }

    visited_urls = set()

    try:
        for redirect_number in range(MAX_REDIRECTS + 1):

            is_valid, error = validate_target_url(current_url)

            if not is_valid:
                return None

            if current_url in visited_urls:
                return None

            visited_urls.add(current_url)

            try:
                response = session.get(
                    current_url,
                    headers=headers,
                    timeout=(4, REQUEST_TIMEOUT),
                    allow_redirects=False,
                    stream=True
                )

            except requests.RequestException:
                return None

            # --------------------------------------------------
            # REDIRECT VALIDATION
            # --------------------------------------------------

            if response.status_code in REDIRECT_STATUSES:

                location = response.headers.get("Location")

                response.close()

                if not location:
                    return None

                if redirect_number >= MAX_REDIRECTS:
                    return None

                next_url = urljoin(current_url, location)

                # Validate the next destination on the next iteration.
                current_url = next_url

                continue

            # --------------------------------------------------
            # RESPONSE SIZE VALIDATION
            # --------------------------------------------------

            content_length = response.headers.get(
                "Content-Length"
            )

            if content_length:
                try:
                    if int(content_length) > MAX_RESPONSE_BYTES:
                        response.close()
                        return None
                except ValueError:
                    response.close()
                    return None

            body = bytearray()

            try:
                for chunk in response.iter_content(
                    chunk_size=16384
                ):

                    if not chunk:
                        continue

                    body.extend(chunk)

                    if len(body) > MAX_RESPONSE_BYTES:
                        response.close()
                        return None

            except requests.RequestException:
                response.close()
                return None

            # Store the bounded response body so existing code can
            # continue using response.text.
            response._content = bytes(body)
            response._content_consumed = True

            return response

        return None

    finally:
        session.close()


# ==========================================================
# 3. EXTERNAL URL CHECK
# ==========================================================

def is_external_url(resource_url, page_hostname):
    """
    Determine whether a resource belongs to another hostname.
    """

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

    except ValueError:
        return False


# ==========================================================
# 4. DEFAULT RESULT
# ==========================================================

def create_default_result():

    return {
        "page_reachable": False,
        "html_analyzed": False,
        "analysis_status": "not_analyzed",

        "status_code": None,
        "final_url": None,
        "content_type": None,

        "page_title": "",

        # Forms
        "forms": 0,
        "password_inputs": 0,
        "external_form_actions": 0,
        "email_form_actions": 0,

        # Links
        "total_anchors": 0,
        "external_links": 0,
        "internal_links": 0,

        # Resources
        "total_resources": 0,
        "external_resources": 0,
        "internal_resources": 0,

        "images": 0,
        "external_images": 0,

        "scripts": 0,
        "external_scripts": 0,

        "stylesheets": 0,
        "external_stylesheets": 0,

        # Other HTML
        "iframe_count": 0,
        "hidden_elements": 0,
        "favicon_present": False,

        # JavaScript behavior
        "onmouseover_present": False,
        "rightclick_blocking": False,
        "popup_behavior": False,
        "suspicious_javascript": False,

        # UCI-style helper information
        "request_url_external_percentage": 0.0,
        "anchor_external_percentage": 0.0,
        "links_in_tags_external_percentage": 0.0,

        # Error
        "html_analysis_error": None,
    }


# ==========================================================
# 5. HTML ANALYSIS
# ==========================================================

def analyze_html(url: str):

    result = create_default_result()

    response = fetch_webpage(url)

    if response is None:
        result["html_analysis_error"] = (
            "Unable to fetch webpage or destination was blocked"
        )
        result["analysis_status"] = "fetch_failed"
        return result

    result["page_reachable"] = True

    result["status_code"] = response.status_code
    result["final_url"] = response.url

    result["content_type"] = response.headers.get(
        "Content-Type",
        ""
    )

    # --------------------------------------------------
    # HTTP STATUS VALIDATION
    # --------------------------------------------------

    if not 200 <= response.status_code < 300:

        result["html_analysis_error"] = (
            f"HTTP error: {response.status_code}"
        )

        result["analysis_status"] = "http_error"

        return result

    # --------------------------------------------------
    # CONTENT TYPE VALIDATION
    # --------------------------------------------------

    content_type = result["content_type"].lower()

    if "text/html" not in content_type:

        result["html_analysis_error"] = (
            "Response is not HTML"
        )

        result["analysis_status"] = "not_html"

        return result

    # --------------------------------------------------
    # PARSE HTML
    # --------------------------------------------------

    try:
        soup = BeautifulSoup(
            response.text,
            "html.parser"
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

    page_html_lower = response.text.lower()

    # --------------------------------------------------
    # PAGE TITLE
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
        attrs={"type": "password"}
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

        try:
            parsed_action = urlparse(
                urljoin(response.url, action)
            )
        except ValueError:
            continue

        action_hostname = (
            parsed_action.hostname or ""
        ).lower().rstrip(".")

        if (
            action_hostname
            and action_hostname != page_hostname
        ):
            result["external_form_actions"] += 1

    # --------------------------------------------------
    # ANCHOR LINKS
    # --------------------------------------------------

    anchors = soup.find_all("a")

    result["total_anchors"] = len(anchors)

    for anchor in anchors:

        href = anchor.get("href")

        if not href:
            continue

        href_lower = href.strip().lower()

        if href_lower.startswith(
            ("#", "javascript:", "mailto:", "tel:", "data:")
        ):
            continue

        try:
            parsed_link = urlparse(
                urljoin(response.url, href)
            )
        except ValueError:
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
        result["internal_links"]
        + result["external_links"]
    )

    if valid_anchors:
        result["anchor_external_percentage"] = (
            result["external_links"]
            / valid_anchors
            * 100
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

        try:
            absolute_url = urljoin(response.url, src)
        except ValueError:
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

        try:
            absolute_url = urljoin(response.url, src)
        except ValueError:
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
                item.lower() for item in (
                    value if isinstance(value, list) else value.split()
                )
            ]
        }
    )

    result["stylesheets"] = len(stylesheet_links)

    for stylesheet in stylesheet_links:

        href = stylesheet.get("href")

        if not href:
            continue

        try:
            absolute_url = urljoin(response.url, href)
        except ValueError:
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
        0
    )

    if total_resources:
        result["request_url_external_percentage"] = (
            external_resources
            / total_resources
            * 100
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

        try:
            absolute_url = urljoin(
                response.url,
                resource_url
            )

            parsed_resource = urlparse(absolute_url)

        except ValueError:
            continue

        resource_hostname = (
            parsed_resource.hostname or ""
        ).lower().rstrip(".")

        if not resource_hostname:
            continue

        valid_tagged_resources += 1

        if resource_hostname != page_hostname:
            external_tagged_resources += 1

    if valid_tagged_resources:
        result["links_in_tags_external_percentage"] = (
            external_tagged_resources
            / valid_tagged_resources
            * 100
        )

    # --------------------------------------------------
    # IFRAMES
    # --------------------------------------------------

    iframes = soup.find_all("iframe")

    result["iframe_count"] = len(iframes)

    # --------------------------------------------------
    # FAVICON
    # --------------------------------------------------

    for link in soup.find_all("link"):

        rel = link.get("rel", [])

        if isinstance(rel, str):
            rel = rel.split()

        rel_values = [
            item.lower() for item in rel
        ]

        if "icon" in rel_values:
            result["favicon_present"] = True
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
        "event.which==3"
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
        "showmodaldialog"
    ]

    result["popup_behavior"] = any(
        pattern in page_html_lower
        for pattern in popup_patterns
    )

    # --------------------------------------------------
    # HIDDEN ELEMENTS
    # --------------------------------------------------

    hidden_elements = soup.find_all(
        attrs={"type": "hidden"}
    )

    result["hidden_elements"] = len(hidden_elements)

    # --------------------------------------------------
    # SUSPICIOUS JAVASCRIPT
    # --------------------------------------------------

    suspicious_js_patterns = [
        "eval(",
        "unescape(",
        "fromcharcode(",
        "document.write("
    ]

    result["suspicious_javascript"] = any(
        pattern in page_html_lower
        for pattern in suspicious_js_patterns
    )

    # --------------------------------------------------
    # SUCCESS
    # --------------------------------------------------

    result["html_analyzed"] = True
    result["analysis_status"] = "analyzed"

    return result
