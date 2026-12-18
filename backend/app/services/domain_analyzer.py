
from urllib.parse import urlparse
import socket


def analyze_domain(url: str):
    """
    Analyze hostname and DNS resolution.

    DNS status:
    - resolved: hostname successfully resolved.
    - not_resolved: DNS explicitly reports that the hostname
      does not exist.
    - unknown: DNS lookup failed for another reason.

    A temporary DNS/network failure must not be treated as
    proof that a domain does not exist.
    """

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    result = {
        "hostname": hostname,
        "domain_exists": None,
        "dns_record": None,
        "ip_addresses": [],
        "ip_address_count": 0,
        "dns_error": None,
        "dns_status": "unknown",
    }

    if not hostname:
        result["dns_error"] = "No hostname found"
        return result

    try:
        addresses = socket.getaddrinfo(hostname, None)

        ip_addresses = {
            address[4][0]
            for address in addresses
            if address and address[4] and address[4][0]
        }

        result["ip_addresses"] = sorted(ip_addresses)
        result["ip_address_count"] = len(ip_addresses)

        if ip_addresses:
            result["domain_exists"] = True
            result["dns_record"] = True
            result["dns_status"] = "resolved"
        else:
            result["domain_exists"] = None
            result["dns_record"] = None
            result["dns_status"] = "unknown"
            result["dns_error"] = "DNS returned no IP addresses"

    except socket.gaierror as error:
        result["dns_error"] = str(error)

        if error.errno == socket.EAI_NONAME:
            result["domain_exists"] = False
            result["dns_record"] = False
            result["dns_status"] = "not_resolved"
        else:
            result["dns_status"] = "unknown"

    except Exception as error:
        result["dns_error"] = str(error)
        result["dns_status"] = "unknown"

    return result
