
from unittest.mock import Mock

import pytest
import requests

from backend.app.services.pinned_transport import PinnedIPAdapter


def test_legacy_connection_method_rejects_proxies():
    adapter = PinnedIPAdapter("127.0.0.1")

    with pytest.raises(
        ValueError,
        match="Proxy connections are not supported",
    ):
        adapter.get_connection(
            "http://example.com/",
            proxies={"http": "http://127.0.0.1:8080"},
        )


def test_tls_context_connection_method_rejects_proxies():
    adapter = PinnedIPAdapter("127.0.0.1")
    request = requests.Request(
        "GET",
        "https://example.com/",
    ).prepare()

    with pytest.raises(
        ValueError,
        match="Proxy connections are not supported",
    ):
        adapter.get_connection_with_tls_context(
            request,
            verify=True,
            proxies={"https": "http://127.0.0.1:8080"},
        )


def test_close_closes_all_cached_pools_and_clears_cache():
    adapter = PinnedIPAdapter("127.0.0.1")

    first_pool = adapter.get_connection(
        "http://example.com/"
    )
    second_pool = adapter.get_connection(
        "https://example.org/"
    )

    first_close = Mock(wraps=first_pool.close)
    second_close = Mock(wraps=second_pool.close)

    first_pool.close = first_close
    second_pool.close = second_close

    assert len(adapter._pools) == 2

    adapter.close()

    first_close.assert_called_once()
    second_close.assert_called_once()
    assert adapter._pools == {}
