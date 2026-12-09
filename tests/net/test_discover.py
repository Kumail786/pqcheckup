"""Tests for HTML origin discovery (pure, no network)."""

from __future__ import annotations

from pqcheckup.net.discover import (
    DiscoveredOrigin,
    extract_origins,
    is_third_party,
    registrable_domain,
)

PAGE = """
<html><head>
<link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Inter">
<link rel="preconnect" href="https://fonts.gstatic.com">
<link rel="preload" as="font" href="https://cdn.example.com/f.woff2">
<script src="https://www.googletagmanager.com/gtag/js"></script>
<script src="/local/app.js"></script>
<script src="//ajax.cloudflare.com/cdn.js"></script>
</head><body>
<img src="https://img.example.com/logo.png" srcset="https://img2.cdn.net/a.png 2x">
<iframe src="https://www.youtube.com/embed/x"></iframe>
<form action="https://pay.stripe.com/checkout"></form>
<a href="https://ignore-anchor.com">x</a>
<img src="data:image/png;base64,AAAA">
</body></html>
"""


def _hosts(origins: list[DiscoveredOrigin]) -> list[str]:
    return [o.host for o in origins]


def test_finds_external_origins_with_sources() -> None:
    origins = extract_origins("example.com", PAGE)
    by_host = {o.host: o for o in origins}
    assert by_host["fonts.googleapis.com"].source == "style"
    assert by_host["fonts.gstatic.com"].source == "preconnect"
    assert by_host["www.googletagmanager.com"].source == "script"
    assert by_host["ajax.cloudflare.com"].source == "script"  # protocol-relative //host
    assert by_host["www.youtube.com"].source == "frame"
    assert by_host["pay.stripe.com"].source == "form"
    assert by_host["img2.cdn.net"].source == "image"  # from srcset


def test_skips_anchors_data_uris_and_relative_paths() -> None:
    hosts = _hosts(extract_origins("example.com", PAGE))
    assert "ignore-anchor.com" not in hosts  # plain <a href> is navigation, not a sub-resource
    assert all(not h.startswith("data") for h in hosts)
    # "/local/app.js" is same-origin and contributes no external host.


def test_classifies_first_party_subdomains() -> None:
    # cdn.example.com / img.example.com are the same registrable domain -> not third party.
    assert is_third_party("example.com", "cdn.example.com") is False
    assert is_third_party("example.com", "img.example.com") is False
    assert is_third_party("example.com", "pay.stripe.com") is True
    assert is_third_party("www.example.com", "example.com") is False


def test_excludes_the_page_host_itself() -> None:
    html = '<script src="https://example.com/a.js"></script><img src="https://x.io/b.png">'
    hosts = _hosts(extract_origins("example.com", html))
    assert hosts == ["x.io"]


def test_deduplicates_by_host_and_port() -> None:
    html = (
        '<script src="https://a.cdn.net/1.js"></script>'
        '<script src="https://a.cdn.net/2.js"></script>'
        '<img src="https://a.cdn.net/3.png">'
    )
    assert _hosts(extract_origins("example.com", html)) == ["a.cdn.net"]


def test_parses_explicit_port() -> None:
    html = '<script src="https://api.vendor.com:8443/x.js"></script>'
    origins = extract_origins("example.com", html)
    assert (origins[0].host, origins[0].port) == ("api.vendor.com", 8443)


def test_respects_max_origins() -> None:
    html = "".join(f'<script src="https://h{i}.net/a.js"></script>' for i in range(20))
    assert len(extract_origins("example.com", html, max_origins=5)) == 5


def test_handles_empty_and_malformed_html() -> None:
    assert extract_origins("example.com", "") == []
    assert extract_origins("example.com", "<not really < html >>> <<") == []


def test_ignores_bad_hosts() -> None:
    html = (
        '<script src="https://bad_host!/x.js"></script><script src="https://ok.net/y.js"></script>'
    )
    assert _hosts(extract_origins("example.com", html)) == ["ok.net"]


def test_dns_prefetch_only_origin_is_left_out() -> None:
    # A dns-prefetch hint resolves a name but opens no TLS connection: nothing to grade.
    html = (
        '<link rel="dns-prefetch" href="//hint-only.example.net">'
        '<script src="https://real.example.org/a.js"></script>'
    )
    assert _hosts(extract_origins("example.com", html)) == ["real.example.org"]


def test_strongest_kind_wins_over_first_seen() -> None:
    # Prefetched in <head>, then loaded as a script: it IS a connection, labelled "script".
    html = (
        '<link rel="dns-prefetch" href="//bat.vendor.com">'
        '<script src="https://bat.vendor.com/bat.js"></script>'
    )
    (origin,) = extract_origins("example.com", html)
    assert origin.source == "script"
    assert origin.kinds == ("script", "dns-prefetch")


def test_preconnect_and_preload_are_connections_with_their_own_labels() -> None:
    html = (
        '<link rel="preconnect dns-prefetch" href="https://pc.example.net">'
        '<link rel="preload" as="script" href="https://pl.example.net/x.js">'
        '<link rel="modulepreload" href="https://mp.example.net/m.js">'
        '<link rel="preload" href="https://f.example.net/a.woff2">'
    )
    by_host = {o.host: o for o in extract_origins("example.com", html)}
    assert by_host["pc.example.net"].source == "preconnect"
    assert by_host["pc.example.net"].kinds == ("preconnect", "dns-prefetch")
    assert by_host["pl.example.net"].source == "preload"
    assert by_host["mp.example.net"].source == "preload"
    assert by_host["f.example.net"].source == "font"


def test_max_origins_counts_only_returned_origins() -> None:
    hints = "".join(f'<link rel="dns-prefetch" href="//h{i}.net">' for i in range(20))
    html = hints + '<script src="https://real.net/a.js"></script>'
    assert _hosts(extract_origins("example.com", html, max_origins=5)) == ["real.net"]


def test_third_party_uses_the_public_suffix_list() -> None:
    # Multi-label public suffixes: last-two-labels would call all of these the same site.
    assert is_third_party("limton.com.pk", "cdn.other.com.pk") is True
    assert is_third_party("www.limton.com.pk", "static.limton.com.pk") is False
    assert is_third_party("www.bbc.co.uk", "www.amazon.co.uk") is True
    assert is_third_party("www.bbc.co.uk", "static.bbc.co.uk") is False
    # Private-section suffixes: different github.io / cloudfront.net tenants are different sites.
    assert is_third_party("alice.github.io", "bob.github.io") is True
    assert is_third_party("d1.cloudfront.net", "d2.cloudfront.net") is True
    assert registrable_domain("www.naheed.pk") == "naheed.pk"


def test_registrable_domain_edge_cases() -> None:
    assert registrable_domain("1.2.3.4") == "1.2.3.4"  # IP literal is its own site
    assert registrable_domain("[2001:db8::1]") == "[2001:db8::1]"
    assert registrable_domain("com.pk") == "com.pk"  # a bare public suffix
    assert registrable_domain("WWW.Example.COM.") == "example.com"
    assert is_third_party("1.2.3.4", "1.2.3.5") is True
