
import ipaddress
import socket
from urllib.parse import urlsplit

from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util.connection import create_connection


def resolve_public_addresses(hostname, port):
    """Resolve a hostname and reject non-public DNS destinations."""

    try:
        records = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except (socket.gaierror, OSError) as exc:
        raise ValueError("Hostname could not be resolved") from exc

    addresses = []

    for record in records:
        try:
            address = ipaddress.ip_address(record[4][0])
        except ValueError as exc:
            raise ValueError("Invalid DNS address") from exc

        if not address.is_global:
            raise ValueError("Non-public network destinations are blocked")

        value = str(address)

        if value not in addresses:
            addresses.append(value)

    if not addresses:
        raise ValueError("No public destination addresses found")

    return addresses


class PinnedConnectionMixin:
    """Connect to a validated IP while retaining the original hostname."""

    def __init__(self, *args, pinned_ip=None, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        if not self.pinned_ip:
            raise OSError("No validated destination IP was supplied")

        return create_connection(
            (self.pinned_ip, self.port),
            self.timeout,
            source_address=self.source_address,
            socket_options=self.socket_options,
        )


class PinnedHTTPConnection(PinnedConnectionMixin, HTTPConnection):
    pass


class PinnedHTTPSConnection(PinnedConnectionMixin, HTTPSConnection):
    pass


class PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = PinnedHTTPConnection


class PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = PinnedHTTPSConnection


class PinnedIPAdapter(HTTPAdapter):
    """Connect to a validated IP while retaining the original hostname."""

    def __init__(self, pinned_ip, *args, **kwargs):
        self.pinned_ip = str(ipaddress.ip_address(pinned_ip))
        self._pools = {}

        super().__init__(*args, **kwargs)

    @staticmethod
    def _pool_configuration_key(scheme, hostname, port, pool_kwargs):
        tls_key = tuple(
            sorted(
                (key, repr(value))
                for key, value in pool_kwargs.items()
            )
        )

        return scheme, hostname, port, tls_key

    def _get_or_create_pool(
        self,
        scheme,
        hostname,
        port,
        pool_kwargs=None,
    ):
        if scheme not in {"http", "https"} or not hostname:
            raise ValueError("Unsupported connection URL")

        pool_kwargs = dict(pool_kwargs or {})

        # Plain HTTP must not receive TLS-only pool arguments.
        if scheme == "http":
            pool_kwargs = {}

        key = self._pool_configuration_key(
            scheme,
            hostname,
            port,
            pool_kwargs,
        )

        if key not in self._pools:
            pool_class = (
                PinnedHTTPSConnectionPool
                if scheme == "https"
                else PinnedHTTPConnectionPool
            )

            self._pools[key] = pool_class(
                host=hostname,
                port=port,
                pinned_ip=self.pinned_ip,
                maxsize=self._pool_maxsize,
                block=self._pool_block,
                **pool_kwargs,
            )

        return self._pools[key]

    def get_connection(self, url, proxies=None):
        """Compatibility path for the legacy adapter API."""

        if proxies:
            raise ValueError("Proxy connections are not supported")

        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname

        if scheme not in {"http", "https"} or not hostname:
            raise ValueError("Unsupported connection URL")

        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Invalid connection port") from exc

        port = port or (443 if scheme == "https" else 80)

        return self._get_or_create_pool(
            scheme,
            hostname,
            port,
        )

    def get_connection_with_tls_context(
        self,
        request,
        verify,
        proxies=None,
        cert=None,
    ):
        """Preserve Requests TLS settings for pinned HTTPS connections."""

        if proxies:
            raise ValueError("Proxy connections are not supported")

        try:
            host_params, pool_kwargs = (
                self.build_connection_pool_key_attributes(
                    request,
                    verify,
                    cert,
                )
            )
        except ValueError as exc:
            raise ValueError("Invalid connection configuration") from exc

        scheme = host_params.get("scheme")
        hostname = host_params.get("host")
        port = host_params.get("port")

        if not hostname or scheme not in {"http", "https"}:
            raise ValueError("Unsupported connection URL")

        port = port or (443 if scheme == "https" else 80)

        return self._get_or_create_pool(
            scheme,
            hostname,
            port,
            pool_kwargs,
        )

    def close(self):
        for pool in self._pools.values():
            pool.close()

        self._pools.clear()
        super().close()
