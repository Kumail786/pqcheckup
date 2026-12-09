"""How-to guides: the list behind /guides, each guide's page and the sitemap."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

__all__ = ["GUIDES", "GUIDES_BY_SLUG", "Guide"]


@dataclass(frozen=True)
class Guide:
    slug: str
    template: str
    title: str
    summary: str
    published: str  # ISO date
    updated: str  # ISO date

    @property
    def path(self) -> str:
        return f"/guides/{self.slug}"

    @property
    def updated_text(self) -> str:
        d = date.fromisoformat(self.updated)
        return f"{d.day} {d:%B %Y}"


GUIDES: tuple[Guide, ...] = (
    Guide(
        slug="check-website-post-quantum-encryption",
        template="guide_check_website.html",
        title="How to check if a website uses post-quantum encryption",
        summary="Three ways to see which key exchange a website picks: an online check, your "
        "browser\u2019s developer tools, or one command.",
        published="2026-12-10",
        updated="2026-12-10",
    ),
    Guide(
        slug="what-is-x25519mlkem768",
        template="guide_x25519mlkem768.html",
        title="What is X25519MLKEM768?",
        summary="The hybrid post-quantum key exchange browsers use in TLS 1.3: what it is, why "
        "it is hybrid, and who supports it.",
        published="2026-12-10",
        updated="2026-12-10",
    ),
    Guide(
        slug="nginx-post-quantum-tls",
        template="guide_nginx.html",
        title="How to enable post-quantum TLS in nginx",
        summary="Get nginx onto OpenSSL 3.5 or newer, remove the setting that blocks the "
        "hybrid, and verify.",
        published="2026-12-10",
        updated="2026-12-10",
    ),
)

GUIDES_BY_SLUG = {g.slug: g for g in GUIDES}
