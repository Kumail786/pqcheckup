"""Live checks against public hosts, as observed on 2026-12-06 (IMPLEMENTATION_PLAN §9, PLAN §6.4).

Deselected by default; run with ``pytest tests/net -m network -v``. Each host is scanned once per
session (cached) and strictly one after another, so the suite stays polite. Every test names its
exact host: apex and www can sit on different infrastructure and are never substituted.
If a site has really changed, update the expectation here and say so in the change notes.

Only large public sites are named here. Expectations for other hosts come from a private TOML
file named by ``PQCHECKUP_LIVE_HOSTS`` (see ``tests/helpers/live_hosts.py``); without it,
``test_private_host`` is skipped.
"""

from __future__ import annotations

from functools import cache

import pytest

from pqcheckup.models import EndpointResult, GroupSupport, KexStatus, ScanOptions, TargetSpec
from pqcheckup.net.scan import scan_endpoint
from tests.helpers.live_hosts import LiveHost, live_host_params, load_live_hosts

pytestmark = pytest.mark.network

PRIVATE_HOSTS = load_live_hosts()


@cache
def live(host: str, ssh: bool = False) -> EndpointResult:
    options = ScanOptions(timeout_s=8, endpoint_budget_s=60, ssh=ssh)
    return scan_endpoint(TargetSpec(host, 443), options)


def _kex(ep: EndpointResult) -> KexStatus:
    assert ep.error is None, ep.error
    assert ep.tls is not None
    return ep.tls.kex_status


def _platform_keys(ep: EndpointResult) -> set[str]:
    return {p.key for p in ep.platforms}


def _assert_pq_default(ep: EndpointResult) -> None:
    assert _kex(ep) == KexStatus.PQ_DEFAULT, ep.tls
    assert ep.tls is not None
    assert ep.tls.preferred_group == 0x11EC
    support = {g.code: g.support for g in ep.tls.groups}
    assert support[0x11EC] == GroupSupport.SUPPORTED


def _assert_h3_pq(ep: EndpointResult) -> None:
    """HTTP/3 (QUIC) on UDP 443 picks X25519MLKEM768 from our first QUIC hello."""
    assert ep.http3 is not None, ep.http_headers.get("alt-svc")
    assert ep.http3.tested and ep.http3.error is None, ep.http3
    assert ep.http3.port == 443
    assert ep.http3.kex_status == KexStatus.PQ_DEFAULT
    assert ep.http3.preferred_group == 0x11EC and ep.http3.pq_groups == [0x11EC]
    assert [p.name for p in ep.http3.probes] == ["h3:preference"]


def test_google_com() -> None:
    ep = live("google.com")
    _assert_pq_default(ep)
    assert ep.tls is not None
    assert ep.tls.realistic_status == "ok"
    assert ep.tls.realistic is not None and ep.tls.realistic.server_share_len == 1120
    assert ep.tls.versions.tls1_0 is True and ep.tls.versions.tls1_1 is True
    assert ep.http_headers.get("server") == "gws"
    assert "google_frontend" in _platform_keys(ep)
    assert ep.cert is not None and ep.cert.trusted is True and ep.cert.hostname_match is True
    _assert_h3_pq(ep)


def test_cloudflare_com() -> None:
    ep = live("cloudflare.com")
    _assert_pq_default(ep)
    assert ep.tls is not None
    assert ep.tls.versions.tls1_0 is True and ep.tls.versions.tls1_1 is True
    assert "cloudflare" in _platform_keys(ep)
    _assert_h3_pq(ep)


def test_github_com_with_ssh() -> None:
    ep = live("github.com", ssh=True)
    assert _kex(ep) == KexStatus.CLASSICAL_ONLY
    assert ep.tls is not None and ep.tls.preferred_group == 0x001D
    assert all(g.support == GroupSupport.NOT_SUPPORTED for g in ep.tls.groups)
    assert ep.tls.groups[0].probe is not None and ep.tls.groups[0].probe.alert == 40
    assert "github" in _platform_keys(ep)
    assert ep.ssh is not None and ep.ssh.error is None, ep.ssh
    assert ep.ssh.banner is not None and ep.ssh.banner.startswith("SSH-2.0-")
    assert ep.ssh.kex_algorithms[0] == "mlkem768x25519-sha256"
    assert ep.ssh.pq_kex_first is True
    assert "ssh-rsa" in ep.ssh.weak_host_keys
    assert ep.http3 is None  # no alt-svc: no UDP sent


def test_www_wikipedia_org() -> None:
    ep = live("www.wikipedia.org")
    assert _kex(ep) == KexStatus.CLASSICAL_ONLY


@pytest.mark.parametrize("expected", live_host_params(PRIVATE_HOSTS))
def test_private_host(expected: LiveHost) -> None:
    """Data-driven checks for the hosts in the PQCHECKUP_LIVE_HOSTS file."""
    ep = live(expected.host)
    assert _kex(ep) == expected.kex_status, ep.tls
    tls = ep.tls
    assert tls is not None
    if expected.preferred_group is not None:
        assert tls.preferred_group == expected.preferred_group
    support = {g.code: g.support for g in tls.groups}
    for code in expected.supported_groups:
        assert support.get(code) == GroupSupport.SUPPORTED, hex(code)
    for version, accepted in expected.tls_versions.items():
        assert getattr(tls.versions, version) is accepted, version
    if expected.control_alert is not None:
        assert tls.control is not None and tls.control.alert == expected.control_alert
    assert set(expected.platforms) <= _platform_keys(ep)
    if expected.cert_trusted is not None:
        assert ep.cert is not None and ep.cert.trusted is expected.cert_trusted
    if expected.http3_pq:
        _assert_h3_pq(ep)
