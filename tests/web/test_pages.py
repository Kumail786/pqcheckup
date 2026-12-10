"""Every page renders, uses only local assets and follows the copy rules."""

from __future__ import annotations

import html
import json
import re
import struct
from pathlib import Path

import pytest

from pqcheckup.constants import VERSION
from pqcheckup.risk import grading
from pqcheckup.web import content
from pqcheckup.web.context import asset_version
from pqcheckup.web.guides import GUIDES
from tests.web.conftest import Web

TEMPLATES = Path(__file__).resolve().parents[2] / "pqcheckup" / "web" / "templates"
STATIC = Path(__file__).resolve().parents[2] / "pqcheckup" / "web" / "static"

PAGES = {
    "/": "Is your website ready for quantum computers?",
    "/deadlines": "Post-quantum deadlines",
    "/code": "Check your code",
    "/audit": "Get a full audit",
    "/audit/thanks": "Thank you",
    "/opt-out": "Opt out of scanning",
    "/about": "How Post-Quantum Checkup works",
    "/terms": "Terms of use",
    "/privacy": "Privacy notice",
    "/research/post-quantum-top-1000": "Post-quantum front doors, classical side doors",
    "/guides": "Post-quantum TLS guides",
    **{g.path: g.title for g in GUIDES},
}


@pytest.mark.parametrize(("path", "heading"), sorted(PAGES.items()))
def test_pages_render(web: Web, path: str, heading: str) -> None:
    response = web.client.get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    # Headings may wrap one phrase in <em> for the display face; compare the text only.
    assert heading in re.sub(r"</?em>", "", response.text)
    # Versioned by content hash, so a deploy is never shown with a stale cached copy.
    v = asset_version()
    assert f'<link rel="stylesheet" href="/static/app.css?v={v}">' in response.text
    assert f'<script src="/static/app.js?v={v}" defer></script>' in response.text


@pytest.mark.parametrize(
    ("path", "ctype"),
    [
        ("/static/app.css", "text/css"),
        ("/static/app.js", "javascript"),
        ("/static/favicon.svg", "image/svg+xml"),
        ("/static/report.css", "text/css"),
        ("/robots.txt", "text/plain"),
        ("/.well-known/security.txt", "text/plain"),
        ("/healthz", "application/json"),
    ],
)
def test_assets_and_text_endpoints(web: Web, path: str, ctype: str) -> None:
    response = web.client.get(path)
    assert response.status_code == 200
    assert ctype in response.headers["content-type"]


def test_landing_explains_in_three_lines(web: Web) -> None:
    text = web.client.get("/").text
    # The hero explains itself in three short lines: eyebrow, heading and one lede sentence.
    hero = text.split('<section class="band hero"', 1)[1].split("</section>", 1)[0]
    assert re.search(
        r'<p class="eyebrow"><span>Free</span><span>No sign-up</span>'
        r"<span>About 30 seconds</span></p>",
        hero,
    )
    assert "Is your website ready for <em>quantum computers</em>?" in hero
    ledes = re.findall(r'<p class="lede">([^<]+)</p>', hero)
    assert len(ledes) == 1 and ledes[0].count(".") <= 2
    assert "Free, no sign-up" in text  # repeated under the closing form
    for name in ('name="domain"', 'name="port"', 'name="ssh"', 'name="ssh_authorized"'):
        assert name in text
    assert "I own this host or am authorized to test it" in text
    assert 'name="situation"' in text and 'name="shelf_life"' in text
    assert '<option value="443"' in text and '<option value="8443"' in text


def test_robots_and_security_txt(web: Web) -> None:
    robots = web.client.get("/robots.txt").text
    # Result pages must stay crawlable so crawlers see their noindex; only /api/ is disallowed.
    assert "Disallow: /api/" in robots
    for path in ("/r/", "/c/"):
        assert f"Disallow: {path}" not in robots
    sec = web.client.get("/.well-known/security.txt").text
    assert re.search(r"^Contact: \S+", sec, re.M)
    assert re.search(r"^Expires: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", sec, re.M)


def test_google_site_verification_file(web: Web) -> None:
    res = web.client.get("/google08bb46d53d738f69.html")
    assert res.status_code == 200
    assert res.text == "google-site-verification: google08bb46d53d738f69.html"


def test_indexnow_key_file(web: Web) -> None:
    from pqcheckup.web.routes_pages import INDEXNOW_KEY

    res = web.client.get(f"/{INDEXNOW_KEY}.txt")
    assert res.status_code == 200
    assert res.text == INDEXNOW_KEY


def test_robots_points_to_sitemap(web: Web) -> None:
    robots = web.client.get("/robots.txt").text
    assert f"Sitemap: {web.ctx.settings.public_url}/sitemap.xml" in robots


def test_sitemap_lists_public_pages_only(web: Web) -> None:
    response = web.client.get("/sitemap.xml")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/xml")
    locs = re.findall(r"<loc>([^<]+)</loc>", response.text)
    base = web.ctx.settings.public_url
    assert f"{base}/" in locs and f"{base}/research/post-quantum-top-1000" in locs
    assert f"{base}/graph" in locs
    for loc in locs:
        path = loc.removeprefix(base)
        assert not path.startswith(("/r/", "/c/", "/g/", "/api/", "/watch", "/opt-out")), loc
        page = web.client.get(path)
        assert page.status_code == 200, loc
        assert "noindex" not in page.headers.get("x-robots-tag", ""), loc
        assert 'name="robots"' not in page.text, loc


def test_sitemap_skips_graph_when_disabled(make_web) -> None:  # type: ignore[no-untyped-def]
    web = make_web(graph_enabled=False)
    assert "/graph<" not in web.client.get("/sitemap.xml").text


@pytest.mark.parametrize(
    "path", ["/", "/graph", "/code", "/deadlines", "/about", "/audit", "/guides"]
)
def test_indexable_pages_have_canonical_and_share_card(web: Web, path: str) -> None:
    text = web.client.get(path + "?utm_source=x").text
    base = web.ctx.settings.public_url
    # The canonical drops the query string, so tracking links do not split the page.
    assert f'<link rel="canonical" href="{base}{path}">' in text
    assert f'<meta property="og:url" content="{base}{path}">' in text
    assert f'<meta property="og:image" content="{base}/static/og-default.png">' in text
    assert '<meta name="twitter:card" content="summary_large_image">' in text
    descriptions = re.findall(r'<meta name="description" content="([^"]+)">', text)
    assert len(descriptions) == 1 and 50 <= len(html.unescape(descriptions[0])) <= 200


def test_page_descriptions_are_unique(web: Web) -> None:
    seen: dict[str, str] = {}
    paths = ("/", "/graph", "/code", "/deadlines", "/about", "/audit", "/guides")
    paths += ("/research/post-quantum-top-1000",)
    for path in (*paths, *(g.path for g in GUIDES)):
        text = web.client.get(path).text
        desc = re.findall(r'<meta name="description" content="([^"]+)">', text)[0]
        assert desc not in seen, f"{path} reuses the description of {seen.get(desc)}"
        seen[desc] = path


def _ld_json(text: str) -> dict:  # type: ignore[type-arg]
    match = re.search(r'<script type="application/ld\+json">(.*?)</script>', text, re.S)
    assert match, "no JSON-LD block"
    data: dict = json.loads(match[1])  # type: ignore[type-arg]
    return data


def test_study_has_its_own_share_card_and_article_data(web: Web) -> None:
    text = web.client.get("/research/post-quantum-top-1000").text
    base = web.ctx.settings.public_url
    assert text.count('<link rel="canonical"') == 1
    assert text.count('property="og:title"') == 1
    assert '<meta property="og:type" content="article">' in text
    assert f'<meta property="og:image" content="{base}/static/og-study-top-1000.png">' in text
    data = _ld_json(text)
    assert data["@type"] == "Article" and data["datePublished"] == "2026-12-09"


def test_home_has_site_name_data(web: Web) -> None:
    text = web.client.get("/").text
    data = _ld_json(text)
    site = next(item for item in data["@graph"] if item["@type"] == "WebSite")
    assert site["name"] == "Post-Quantum Checkup"


@pytest.mark.parametrize("guide", GUIDES, ids=lambda g: g.slug)
def test_guide_pages(web: Web, guide) -> None:  # type: ignore[no-untyped-def]
    response = web.client.get(guide.path)
    assert response.status_code == 200
    text = response.text
    base = web.ctx.settings.public_url
    assert f'<link rel="canonical" href="{base}{guide.path}">' in text
    data = _ld_json(text)
    assert data["@type"] == "TechArticle" and data["headline"] == guide.title
    assert data["datePublished"] == guide.published
    # Every guide ends with the checker and links to the other guides.
    assert 'href="/"' in text
    for other in GUIDES:
        if other is not guide:
            assert f'href="{other.path}"' in text
    # Every internal link on the page works.
    for href in sorted(set(re.findall(r'href="(/[^"#]*)"', text))):
        if href.startswith("/static/"):
            continue
        assert web.client.get(href).status_code == 200, href


def test_guides_index_lists_every_guide(web: Web) -> None:
    text = web.client.get("/guides").text
    for guide in GUIDES:
        assert f'href="{guide.path}"' in text


def test_unknown_guide_is_404(web: Web) -> None:
    assert web.client.get("/guides/no-such-guide").status_code == 404


def test_footer_links_to_guides(web: Web) -> None:
    assert '<a href="/guides">Guides</a>' in web.client.get("/").text


def test_noindex_pages_have_no_canonical(web: Web) -> None:
    for path in ("/no/such/page", "/opt-out"):
        text = web.client.get(path).text
        assert '<link rel="canonical"' not in text and "og:url" not in text, path


@pytest.mark.parametrize("name", ["og-default.png", "og-study-top-1000.png"])
def test_share_images_are_1200_by_630_png(name: str) -> None:
    data = (STATIC / name).read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = struct.unpack(">II", data[16:24])
    assert (width, height) == (1200, 630)
    assert len(data) < 300_000


def test_security_txt_uses_contact_email(make_web) -> None:  # type: ignore[no-untyped-def]
    web = make_web(contact_email="security@pqcheckup.example")
    assert (
        "Contact: mailto:security@pqcheckup.example"
        in web.client.get("/.well-known/security.txt").text
    )


@pytest.mark.parametrize("path", ["/terms", "/privacy"])
def test_legal_pages_marked_draft(web: Web, path: str) -> None:
    assert "Draft — legal review pending" in web.client.get(path).text


def test_about_renders_rubric_and_probes(web: Web) -> None:
    text = web.client.get("/about").text
    base = grading.RUBRIC_BASE or content.RUBRIC_FALLBACK["base"]
    caps = grading.RUBRIC_CAPS or content.RUBRIC_FALLBACK["caps"]
    # Readers see the plain-language meaning and trigger, not internal status codes or cap ids.
    assert html.escape(str(base[0]["meaning"]), quote=False) in text
    assert html.escape(str(caps[0]["trigger"]), quote=False) in text
    for row in base:
        assert f"<td>{row['status']}</td>" not in text
    for row in caps:
        assert f"<td>{row['id']}</td>" not in text
    assert (
        f"pqcheckup/{VERSION} (post-quantum readiness check; +http://localhost:8080/about)" in text
    )
    assert f"SSH-2.0-pqcheckup_{VERSION}" in text
    if content.scanning_doc_table() is None:
        for name, _, _ in content.PROBES:
            assert name in text


def test_about_lists_scanner_ips(make_web) -> None:  # type: ignore[no-untyped-def]
    web = make_web(scanner_ips=("198.51.100.7",))
    assert "198.51.100.7" in web.client.get("/about").text


def test_scanning_doc_table_parser(tmp_path: Path) -> None:
    doc = tmp_path / "scanning.md"
    doc.write_text(
        "# Scanning\n\n## Probe sequence\n\n| # | Probe | Sent |\n|---|---|---|\n"
        "| 1 | `control:x25519` | **TLS 1.3** hello |\n| 2 | version | <b>x</b> |\n\nAfter.\n",
        encoding="utf-8",
    )
    parsed = content.scanning_doc_table(doc)
    assert parsed is not None
    headers, rows = parsed
    assert headers == ["#", "Probe", "Sent"]
    assert rows[0] == ["1", "control:x25519", "TLS 1.3 hello"]
    assert content.scanning_doc_table(tmp_path / "missing.md") is None


def test_not_found_is_friendly_html(web: Web) -> None:
    response = web.client.get("/no/such/page")
    assert response.status_code == 404
    assert "Page not found" in response.text


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_no_api_docs_exposed(web: Web, path: str) -> None:
    assert web.client.get(path).status_code == 404


def test_no_prices_on_public_pages(web: Web) -> None:
    for path in ("/", "/about", "/code", "/terms", "/privacy", "/research/post-quantum-top-1000"):
        assert "$" not in web.client.get(path).text, path


def test_never_claims_quantum_safe(web: Web) -> None:
    for path in PAGES:
        assert "quantum-safe" not in web.client.get(path).text.lower(), path


# --------------------------------------------------------------------------- static analysis
TEMPLATE_FILES = sorted(TEMPLATES.glob("*.html"))


def test_expected_templates_exist() -> None:
    names = {p.name for p in TEMPLATE_FILES}
    assert {
        "base.html",
        "index.html",
        "result.html",
        "code.html",
        "code_result.html",
        "audit.html",
        "audit_thanks.html",
        "optout.html",
        "about.html",
        "terms.html",
        "privacy.html",
        "error.html",
    } <= names


@pytest.mark.parametrize("path", TEMPLATE_FILES, ids=lambda p: p.name)
def test_templates_have_no_external_or_inline_code(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    lowered = text.lower()
    assert '<script src="http' not in lowered
    # JSON-LD is data, never executed (so CSP script-src does not apply); every other script
    # must be a local file.
    assert not re.search(
        r"<script(?![^>]*\bsrc=\"/static/)(?![^>]*\btype=\"application/ld\+json\")", lowered
    ), "inline script"
    for block in re.findall(r"<script type=\"application/ld\+json\">(.*?)</script>", text, re.S):
        assert block.strip().startswith("{{") and block.strip().endswith("| tojson }}"), (
            "JSON-LD must be built with |tojson so it is escaped"
        )
    assert not re.search(r"<link[^>]+href=\"(https?:)?//", lowered), "external stylesheet/link"
    assert "@import" not in lowered
    assert "<style" not in lowered, "inline <style> breaks style-src 'self'"
    assert not re.search(r"\sstyle=", lowered), "inline style attribute"
    assert not re.search(r"\son[a-z]+=", lowered), "inline event handler"
    assert "|safe" not in text.replace(" ", ""), "only the report fragment may be marked safe"
    assert "autoescape false" not in lowered


def test_static_assets_are_self_contained() -> None:
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert "@import" not in css and "url(http" not in css and "//fonts" not in css
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "http://" not in js and "https://" not in js
    assert "eval(" not in js and "innerHTML" not in js


def test_versioned_asset_urls_are_served(web: Web) -> None:
    v = asset_version()
    for path in (f"/static/app.css?v={v}", f"/static/app.js?v={v}"):
        assert web.client.get(path).status_code == 200, path
