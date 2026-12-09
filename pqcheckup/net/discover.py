"""Discover the external origins a web page pulls in, from its HTML.

A site can negotiate post-quantum key exchange on its own domain yet still load scripts, fonts,
frames and APIs from other origins that do not. This finds those origins from the page's declared
resources so each can be graded — the real connection surface, not just the front door.

This is a pure parser (no network): it reads already-fetched HTML and returns deduplicated external
hosts. It sees what the HTML declares (scripts, styles, fonts, images, frames, media, preconnect and
preload hints, form targets); it does not execute JavaScript, so purely dynamic ``fetch()`` calls
are out of scope and the result is described to users as "origins this page references", never
"every connection". A ``dns-prefetch`` hint only resolves a name and opens no TLS connection, so an
origin referenced ONLY that way is not returned (there is no handshake to grade).

"Same site" vs "third party" uses the Public Suffix List (the bundled copy in ``publicsuffixlist``,
private-section suffixes included), so ``shop.example.com.pk`` and ``cdn.other.com.pk`` are
different sites, as are ``a.github.io`` and ``b.github.io``.
"""

from __future__ import annotations

import contextlib
import functools
import ipaddress
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from publicsuffixlist import PublicSuffixList

# (tag, attribute) pairs whose value is a URL we care about.
_URL_ATTRS: dict[str, tuple[str, str]] = {
    "script": ("src", "script"),
    "iframe": ("src", "frame"),
    "embed": ("src", "frame"),
    "object": ("data", "frame"),
    "img": ("src", "image"),
    "source": ("src", "media"),
    "audio": ("src", "media"),
    "video": ("src", "media"),
    "track": ("src", "media"),
    "form": ("action", "form"),
}
_SKIP_SCHEMES = {"data", "blob", "javascript", "mailto", "tel", "about"}
_HOST_RE = re.compile(r"^[a-z0-9.-]{1,253}$")
HINT_ONLY_KINDS = frozenset({"dns-prefetch"})  # resolves a name, opens no connection
# Most telling first: the label shown for an origin referenced in several ways.
_KIND_PRIORITY = (
    "script", "frame", "style", "font", "image", "media", "form", "preload", "preconnect",
)  # fmt: skip


@dataclass(frozen=True)
class DiscoveredOrigin:
    host: str
    port: int
    source: str  # script | frame | style | font | image | media | form | preload | preconnect
    kinds: tuple[str, ...] = ()  # every way the page referenced it (may include dns-prefetch)


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: list[tuple[str, str]] = []  # (raw_url, kind)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "link":
            rels = set(a.get("rel", "").lower().split())
            href = a.get("href", "")
            if not href:
                return
            if "stylesheet" in rels:
                self.found.append((href, "style"))
            if rels & {"preload", "modulepreload"}:
                font = a.get("as", "").lower() == "font" or ".woff" in href.lower()
                self.found.append((href, "font" if font else "preload"))
            if "preconnect" in rels:
                self.found.append((href, "preconnect"))
            if "dns-prefetch" in rels:
                self.found.append((href, "dns-prefetch"))
            return
        spec = _URL_ATTRS.get(tag)
        if spec is not None and a.get(spec[0]):
            self.found.append((a[spec[0]], spec[1]))
        srcset = a.get("srcset", "")
        if srcset:  # "url1 1x, url2 2x" — take each candidate's URL
            for candidate in srcset.split(","):
                url = candidate.strip().split(" ", 1)[0]
                if url:
                    self.found.append((url, "image"))


def _host_port(raw_url: str, base_scheme: str) -> tuple[str, int] | None:
    """Host and port of an absolute or protocol-relative URL, or ``None`` to skip it."""
    url = raw_url.strip()
    if not url or (url.startswith(("#", "/")) and not url.startswith("//")):
        return None  # fragment or site-relative path: same origin, nothing to scan
    if url.startswith("//"):
        url = f"{base_scheme}:{url}"
    parts = urlsplit(url)
    if parts.scheme in _SKIP_SCHEMES or not parts.scheme:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or not _HOST_RE.match(host):
        return None
    try:
        port = parts.port or 443
    except ValueError:
        return None
    return host, port


@functools.cache
def _psl() -> PublicSuffixList:
    from publicsuffixlist import PublicSuffixList  # ~50 ms to load: only when first needed

    return PublicSuffixList()


def registrable_domain(host: str) -> str:
    """The site ("eTLD+1") ``host`` belongs to, per the Public Suffix List.

    An IP literal, or a name that is itself a public suffix, is its own site.
    """
    host = host.lower().rstrip(".")
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(host.strip("[]"))
        return host
    return _psl().privatesuffix(host) or host


def is_third_party(base_host: str, host: str) -> bool:
    return registrable_domain(base_host) != registrable_domain(host)


def extract_origins(
    base_host: str, html: str, *, base_scheme: str = "https", max_origins: int = 12
) -> list[DiscoveredOrigin]:
    """External origins referenced by ``html``, deduplicated by host:port, in first-seen order.

    The page's own host is excluded (it is scanned as the primary), and so is any origin the page
    names only in a ``dns-prefetch`` hint (no connection, nothing to grade). ``source`` is the most
    telling way the page referenced the origin; ``kinds`` lists them all. At most ``max_origins``
    are returned so one page cannot fan out into an unbounded number of scans.
    """
    base_host = base_host.lower().rstrip(".")
    collector = _Collector()
    with contextlib.suppress(Exception):  # malformed HTML must never break a scan
        collector.feed(html)
    kinds: dict[tuple[str, int], set[str]] = {}  # insertion order = first-seen order
    for raw_url, kind in collector.found:
        hp = _host_port(raw_url, base_scheme)
        if hp is None or hp[0] == base_host:
            continue
        kinds.setdefault(hp, set()).add(kind)
    out: list[DiscoveredOrigin] = []
    for (host, port), ks in kinds.items():
        if ks <= HINT_ONLY_KINDS:
            continue
        source = next(k for k in _KIND_PRIORITY if k in ks)
        ordered = tuple(k for k in (*_KIND_PRIORITY, *sorted(HINT_ONLY_KINDS)) if k in ks)
        out.append(DiscoveredOrigin(host=host, port=port, source=source, kinds=ordered))
        if len(out) >= max_origins:
            break
    return out
