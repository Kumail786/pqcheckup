"""Target parsing and endpoint orchestration (pqcheckup.net.scan)."""

from __future__ import annotations

import time

import pytest

from pqcheckup.errors import InvalidTarget
from pqcheckup.models import IpPolicy, KexStatus, ScanOptions, TargetSpec
from pqcheckup.net import scan as scan_module
from pqcheckup.net.httpget import HeaderFetch
from pqcheckup.net.scan import parse_target, scan_endpoint, scan_endpoints
from tests.net.fake_quic import FakeQuicServer, QuicBehavior
from tests.net.fake_tls import Behavior, FakeTlsServer


# --------------------------------------------------------------------------- parse_target
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("example.com", TargetSpec("example.com", 443)),
        ("  Example.COM.  ", TargetSpec("example.com", 443)),
        ("example.com:8443", TargetSpec("example.com", 8443)),
        ("https://www.shop.example/en/products?x=1#top", TargetSpec("www.shop.example", 443)),
        ("https://example.com:8443/", TargetSpec("example.com", 8443)),
        ("http://example.com", TargetSpec("example.com", 443)),
        ("example.com/some/path", TargetSpec("example.com", 443)),
        ("bücher.de", TargetSpec("xn--bcher-kva.de", 443)),
        ("https://BÜCHER.de/", TargetSpec("xn--bcher-kva.de", 443)),
        ("例え.テスト", TargetSpec("xn--r8jz45g.xn--zckzah", 443)),
        ("localhost", TargetSpec("localhost", 443)),
        ("8.8.8.8", TargetSpec("8.8.8.8", 443)),
        ("8.8.8.8:8443", TargetSpec("8.8.8.8", 8443)),
        ("[2606:4700:4700::1111]:443", TargetSpec("2606:4700:4700::1111", 443)),
        ("2606:4700:4700::1111", TargetSpec("2606:4700:4700::1111", 443)),
        ("https://[2001:db8::1]:8443/x", TargetSpec("2001:db8::1", 8443)),
        ("2130706433", TargetSpec("127.0.0.1", 443)),  # legacy integer IPv4 form
        ("0x7f.1", TargetSpec("127.0.0.1", 443)),
        ("ssh://github.com", TargetSpec("github.com", 22)),
    ],
)
def test_parse_target_accepts(text: str, expected: TargetSpec) -> None:
    assert parse_target(text) == expected


def test_parse_target_default_port() -> None:
    assert parse_target("example.com", default_port=8443) == TargetSpec("example.com", 8443)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "exa mple.com",
        "example.com:0",
        "example.com:65536",
        "example.com:abc",
        "ftp://example.com",
        "https://user:pw@example.com/",
        "user@example.com",
        "-bad.example.com",
        "bad-.example.com",
        "a..b",
        "a" * 64 + ".com",
        ".".join(["a" * 60] * 5),
        "1.2.3.999",
        "[::1",
        "exa\tmple.com",
        "example.com\x00",
        "x" * 3000,
    ],
)
def test_parse_target_rejects(text: str) -> None:
    with pytest.raises(InvalidTarget):
        parse_target(text)


@pytest.mark.parametrize("text", ["8.8.8.8", "[::1]:443", "2130706433", "https://1.1.1.1/"])
def test_parse_target_ip_not_allowed(text: str) -> None:
    with pytest.raises(InvalidTarget, match="IP addresses"):
        parse_target(text, allow_ip=False)


# --------------------------------------------------------------------------- scan_endpoint
def test_scan_endpoint_against_fake_server_never_raises() -> None:
    messages: list[str] = []
    with FakeTlsServer(Behavior()) as srv:
        ep = scan_endpoint(
            TargetSpec("localhost", srv.port),
            ScanOptions(timeout_s=1, endpoint_budget_s=15),
            messages.append,
        )
    assert ep.host == "localhost" and ep.port == srv.port
    assert ep.ip == "127.0.0.1" and "127.0.0.1" in ep.resolved_ips
    assert ep.error is None
    assert ep.tls is not None and ep.tls.kex_status == KexStatus.PQ_DEFAULT
    # The fake speaks only enough TLS for raw probes: cert/headers fail softly.
    assert ep.cert is not None and ep.cert.error is not None
    assert ep.http_status is None and ep.http_headers == {}
    assert ep.ssh is None
    assert ep.scanned_at.endswith("Z") and ep.duration_ms > 0
    assert messages[0].endswith("resolving") and messages[-1].endswith("done")
    assert all(m.startswith(f"localhost:{srv.port}: ") for m in messages)


def test_scan_endpoint_blocked_and_unresolvable() -> None:
    blocked = scan_endpoint(
        TargetSpec("localhost", 443), ScanOptions(ip_policy=IpPolicy.PUBLIC_ONLY)
    )
    assert blocked.error == "blocked: localhost resolves to a loopback address"
    assert blocked.tls is None and blocked.ip is None
    missing = scan_endpoint(TargetSpec("nonexistent.invalid", 443), ScanOptions(timeout_s=3))
    assert missing.error is not None and missing.error.startswith("could not resolve")


def test_scan_endpoint_unreachable_sets_error(free_port: int) -> None:
    ep = scan_endpoint(
        TargetSpec("127.0.0.1", free_port), ScanOptions(timeout_s=1, ssh=True, ssh_port=free_port)
    )
    assert ep.tls is not None and ep.tls.kex_status == KexStatus.UNREACHABLE
    assert ep.error is not None and "could not open a TCP connection" in ep.error
    assert ep.ssh is not None and not ep.ssh.reachable


def test_scan_endpoint_respects_budget() -> None:
    opts = ScanOptions(timeout_s=2, endpoint_budget_s=3)
    with FakeTlsServer(Behavior(silent_always=True)) as srv:
        start = time.monotonic()
        ep = scan_endpoint(TargetSpec("localhost", srv.port), opts)
        elapsed = time.monotonic() - start
    assert elapsed < opts.endpoint_budget_s + 1.0
    assert ep.duration_ms <= (opts.endpoint_budget_s + 1.0) * 1000
    assert ep.tls is not None and ep.tls.kex_status == KexStatus.INCONCLUSIVE


def test_broken_progress_callback_is_ignored() -> None:
    def boom(message: str) -> None:
        raise RuntimeError("ui went away")

    ep = scan_endpoint(
        TargetSpec("localhost", 443), ScanOptions(ip_policy=IpPolicy.PUBLIC_ONLY), boom
    )
    assert ep.error is not None


def test_scan_endpoints_keeps_order() -> None:
    with FakeTlsServer(Behavior()) as a, FakeTlsServer(Behavior(tls13=False)) as b:
        specs = [
            TargetSpec("localhost", a.port),
            TargetSpec("nonexistent.invalid", 443),
            TargetSpec("127.0.0.1", b.port),
        ]
        results = scan_endpoints(specs, ScanOptions(timeout_s=1, endpoint_budget_s=15))
    assert [(r.host, r.port) for r in results] == [(s.host, s.port) for s in specs]
    assert results[0].tls is not None and results[0].tls.kex_status == KexStatus.PQ_DEFAULT
    assert results[1].error is not None
    assert results[2].tls is not None and results[2].tls.kex_status == KexStatus.NO_TLS13
    assert scan_endpoints([], ScanOptions()) == []


# --------------------------------------------------------------------------- HTTP/3
def _advertise_h3(monkeypatch: pytest.MonkeyPatch, port: int) -> None:
    """The fake TLS server cannot answer ``HEAD /``; pretend it sent ``alt-svc: h3``."""

    def fake_headers(*_args: object, **_kwargs: object) -> HeaderFetch:
        return HeaderFetch(status=200, headers={"alt-svc": f'h3=":{port}"; ma=86400'})

    monkeypatch.setattr(scan_module, "fetch_headers", fake_headers)


def test_scan_endpoint_tests_http3_when_advertised(monkeypatch: pytest.MonkeyPatch) -> None:
    opts = ScanOptions(timeout_s=1, endpoint_budget_s=15)
    with FakeTlsServer(Behavior(tls13=False)) as tcp:
        _advertise_h3(monkeypatch, tcp.port)
        with FakeQuicServer(QuicBehavior(), port=tcp.port) as udp:
            ep = scan_endpoint(TargetSpec("localhost", tcp.port), opts)
            sent = udp.datagrams
    assert ep.tls is not None and ep.tls.kex_status == KexStatus.NO_TLS13
    assert ep.http3 is not None and ep.http3.tested
    assert ep.http3.kex_status == KexStatus.PQ_DEFAULT and ep.http3.port == tcp.port
    assert ep.http3.preferred_group == 0x11EC
    assert sent and sent[0].hello is not None and sent[0].hello.sni == "localhost"
    # Off switch: no UDP at all.
    with FakeTlsServer(Behavior(tls13=False)) as tcp:
        _advertise_h3(monkeypatch, tcp.port)
        with FakeQuicServer(QuicBehavior(), port=tcp.port) as udp:
            off = scan_endpoint(
                TargetSpec("localhost", tcp.port),
                ScanOptions(timeout_s=1, endpoint_budget_s=15, http3_probe=False),
            )
            assert udp.datagrams == []
    assert off.http3 is None


def test_scan_endpoint_http3_failure_is_not_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    opts = ScanOptions(timeout_s=1, endpoint_budget_s=15)
    with FakeTlsServer(Behavior()) as tcp:
        _advertise_h3(monkeypatch, tcp.port)  # nothing listens on this UDP port
        ep = scan_endpoint(TargetSpec("localhost", tcp.port), opts)
    assert ep.error is None
    assert ep.tls is not None and ep.tls.kex_status == KexStatus.PQ_DEFAULT
    assert ep.http3 is not None and not ep.http3.tested
    assert ep.http3.kex_status == KexStatus.UNREACHABLE and ep.http3.error


def test_scan_endpoint_without_alt_svc_sends_no_udp() -> None:
    with FakeTlsServer(Behavior()) as tcp, FakeQuicServer(QuicBehavior(), port=tcp.port) as udp:
        ep = scan_endpoint(TargetSpec("localhost", tcp.port), ScanOptions(timeout_s=1))
        assert udp.datagrams == []
    assert ep.http3 is None
