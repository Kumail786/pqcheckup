"""Discover the external origins a web page pulls in, from its HTML.

A site can negotiate post-quantum key exchange on its own domain yet still load scripts, fonts,
frames and APIs from other origins that do not. This finds those origins from the page's declared
resources so each can be graded — the real connection surface, not just the front door.

This is a pure parser (no network): it reads already-fetched HTML and returns deduplicated external
hosts. It sees what the HTML declares (scripts, styles, fonts, images, frames, preconnect hints,
form targets); it does not execute JavaScript, so purely dynamic ``fetch()`` calls are out of scope
and the result is described to users as "origins this page references", never "every connection".
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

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
_PRECONNECT_RELS = {"preconnect", "dns-prefetch", "preload", "modulepreload"}
_SKIP_SCHEMES = {"data", "blob", "javascript", "mailto", "tel", "about"}
_HOST_RE = re.compile(r"^[a-z0-9.-]{1,253}$")


@dataclass(frozen=True)
class DiscoveredOrigin:
    host: str
    port: int
    source: str  # script | style | font | image | frame | media | preconnect | form | resource


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: list[tuple[str, str]] = []  # (raw_url, source)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "link":
            rel = a.get("rel", "").lower()
            href = a.get("href", "")
            if not href:
                return
            if "stylesheet" in rel:
                self.found.append((href, "style"))
            elif a.get("as", "").lower() == "font" or (
                rel == "preload" and ".woff" in href.lower()
            ):
                self.found.append((href, "font"))
            elif any(r in rel for r in _PRECONNECT_RELS):
                self.found.append((href, "preconnect"))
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


def _registrable(host: str) -> str:
    # Approximate: last two labels. Good enough for a same-site vs third-party label, not security.
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def is_third_party(base_host: str, host: str) -> bool:
    return _registrable(base_host) != _registrable(host)


def extract_origins(
    base_host: str, html: str, *, base_scheme: str = "https", max_origins: int = 12
) -> list[DiscoveredOrigin]:
    """External origins referenced by ``html``, deduplicated by host:port, in first-seen order.

    The page's own host is excluded (it is scanned as the primary). At most ``max_origins`` are
    returned so one page cannot fan out into an unbounded number of scans.
    """
    base_host = base_host.lower().rstrip(".")
    collector = _Collector()
    with contextlib.suppress(Exception):  # malformed HTML must never break a scan
        collector.feed(html)
    out: list[DiscoveredOrigin] = []
    seen: set[tuple[str, int]] = {(base_host, 443), (base_host, 8443)}
    for raw_url, source in collector.found:
        hp = _host_port(raw_url, base_scheme)
        if hp is None or hp in seen or hp[0] == base_host:
            continue
        seen.add(hp)
        out.append(DiscoveredOrigin(host=hp[0], port=hp[1], source=source))
        if len(out) >= max_origins:
            break
    return out
