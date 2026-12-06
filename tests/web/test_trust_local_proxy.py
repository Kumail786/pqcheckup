"""PQCHECKUP_TRUST_PROXY=local: identity from Caddy's X-Forwarded-For, only via a local peer."""

from __future__ import annotations

import pytest
from starlette.requests import Request

from pqcheckup.web.config import ConfigError, Settings
from pqcheckup.web.security import client_ip


def _request(peer: str, xff: str | None = None, fly: str | None = None) -> Request:
    headers = []
    if xff is not None:
        headers.append((b"x-forwarded-for", xff.encode()))
    if fly is not None:
        headers.append((b"fly-client-ip", fly.encode()))
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": headers,
        "client": (peer, 5000),
    }
    return Request(scope)


LOCAL = Settings(trust_proxy="local")


@pytest.mark.parametrize("peer", ["127.0.0.1", "::1", "172.18.0.3", "10.0.0.5"])
def test_last_forwarded_entry_from_local_proxy(peer: str) -> None:
    assert client_ip(_request(peer, "203.0.113.7"), LOCAL) == "203.0.113.7"
    # A client-supplied entry ahead of the proxy's own is ignored.
    assert client_ip(_request(peer, "1.2.3.4, 203.0.113.7"), LOCAL) == "203.0.113.7"
    assert client_ip(_request(peer, "2001:db8::9"), LOCAL) == "2001:db8::9"


def test_forwarded_header_ignored_from_public_peer() -> None:
    assert client_ip(_request("8.8.8.8", "203.0.113.7"), LOCAL) == "8.8.8.8"


def test_missing_or_empty_header_falls_back_to_peer() -> None:
    assert client_ip(_request("172.18.0.3"), LOCAL) == "172.18.0.3"
    assert client_ip(_request("172.18.0.3", " "), LOCAL) == "172.18.0.3"


def test_local_mode_ignores_fly_header_and_fly_mode_ignores_xff() -> None:
    assert client_ip(_request("172.18.0.3", fly="203.0.113.7"), LOCAL) == "172.18.0.3"
    fly = Settings(trust_proxy="fly")
    assert client_ip(_request("172.18.0.3", "203.0.113.7"), fly) == "172.18.0.3"


def test_default_mode_ignores_forwarded_headers() -> None:
    assert client_ip(_request("127.0.0.1", "203.0.113.7"), Settings()) == "127.0.0.1"


def test_long_values_are_capped() -> None:
    assert len(client_ip(_request("127.0.0.1", "a" * 500), LOCAL)) == 64


def test_env_accepts_local_and_rejects_unknown() -> None:
    assert Settings.from_env({"PQCHECKUP_TRUST_PROXY": "local"}).trust_proxy == "local"
    with pytest.raises(ConfigError, match="none, fly or local"):
        Settings.from_env({"PQCHECKUP_TRUST_PROXY": "cloudflare"})
