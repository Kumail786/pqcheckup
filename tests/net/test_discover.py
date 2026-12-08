"""Tests for HTML origin discovery (pure, no network)."""

from __future__ import annotations

from pqcheckup.net.discover import DiscoveredOrigin, extract_origins, is_third_party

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
