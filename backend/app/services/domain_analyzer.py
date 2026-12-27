
import ipaddress
import socket
from urllib.parse import urlparse

from backend.app.services.url_utils import ensure_http_scheme


def _is_public_ip(address: str) -> bool:
    """Return True only for globally routable IP addresses."""
    try:
        return ipaddress.ip_address(address).is_global
    except (ValueError, TypeError):
        return False


def analyze_domain(url: str):
    """
    Analyze hostname and DNS resolution.

    Only globally routable IP addresses are exposed.

    DNS status:
    - resolved: hostname successfully resolved, including when
      its answers contain only non-public IP addresses.
    - not_resolved: DNS explicitly reports that the hostname
      does not exist.
    - unknown: DNS lookup failed for another reason.
    """

    if not isinstance(url, str) or not url.strip():
        return {
            "hostname": "",
            "domain_exists": None,
            "dns_record": None,
            "ip_addresses": [],
            "ip_address_count": 0,
            "non_public_addresses_filtered": False,
            "dns_error": "Invalid or empty URL",
            "dns_status": "unknown",
        }

    try:
        url = ensure_http_scheme(url, default_scheme="https")
    except ValueError:
        return {
            "hostname": "",
            "domain_exists": None,
            "dns_record": None,
            "ip_addresses": [],
            "ip_address_count": 0,
            "non_public_addresses_filtered": False,
            "dns_error": "Invalid or unsupported URL",
            "dns_status": "unknown",
        }

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        # Accessing .port forces validation of malformed port values.
        parsed.port

    except (ValueError, TypeError):
        hostname = ""

    result = {
        "hostname": hostname,
        "domain_exists": None,
        "dns_record": None,
        "ip_addresses": [],
        "ip_address_count": 0,
        "non_public_addresses_filtered": False,
        "dns_error": None,
        "dns_status": "unknown",
    }

    if not hostname:
        result["dns_error"] = "Invalid URL or no hostname found"
        return result

    try:
        addresses = socket.getaddrinfo(hostname, None)

        resolved_addresses = set()

        for address in addresses:
            if not address or not address[4]:
                continue

            ip_address = address[4][0]

            if ip_address:
                resolved_addresses.add(ip_address)

        if not resolved_addresses:
            result["dns_error"] = "DNS returned no IP addresses"
            return result

        public_addresses = sorted(
            address
            for address in resolved_addresses
            if _is_public_ip(address)
        )

        result["ip_addresses"] = public_addresses
        result["ip_address_count"] = len(public_addresses)
        result["non_public_addresses_filtered"] = (
            len(public_addresses) != len(resolved_addresses)
        )

        result["domain_exists"] = True
        result["dns_record"] = True
        result["dns_status"] = "resolved"

    except socket.gaierror as error:
        if error.errno == socket.EAI_NONAME:
            result["domain_exists"] = False
            result["dns_record"] = False
            result["dns_status"] = "not_resolved"
            result["dns_error"] = "Hostname could not be resolved"
        else:
            result["dns_status"] = "unknown"
            result["dns_error"] = "DNS lookup failed"

    except Exception:
        result["dns_status"] = "unknown"
        result["dns_error"] = "Unexpected DNS analysis error"

    return result
