"""Review fix #8: deprecated IPv6 site-local fec0::/10 is blocked like other private ranges."""

from __future__ import annotations

import pytest

from pqcheckup.net.ipguard import forbidden_reason, parse_ip


@pytest.mark.parametrize("addr", ["fec0::1", "feff:ffff::1", "fec0:0:0:ffff::1"])
def test_site_local_blocked(addr: str) -> None:
    ip = parse_ip(addr)
    assert ip is not None
    assert forbidden_reason(ip)


def test_public_v6_still_allowed() -> None:
    ip = parse_ip("2606:4700:4700::1111")
    assert ip is not None and forbidden_reason(ip) is None
