"""Connection-graph scan: grade a site AND the external origins its page pulls in.

Most checkers look at one domain's one handshake. But a browser loading a page also connects to the
site's CDN, fonts, analytics, frames and APIs — often other origins that are not post-quantum. This
fetches the page, discovers those origins (:mod:`pqcheckup.net.discover`), scans each with the same
engine and grading as a normal scan, and reports the weakest link. It reuses the multi-domain scan
path, so there is no separate crypto or grading logic.

Safety: every discovered host goes through the same resolver + IP-pinning guard as any scan target
(``options.ip_policy``), and the number of origins is capped, so one page cannot fan a scan out to
an unbounded set of hosts.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from pqcheckup.errors import PqcheckupError
from pqcheckup.models import EndpointResult, IpPolicy, ScanOptions, TargetSpec
from pqcheckup.net.connect import fetch_https
from pqcheckup.net.discover import extract_origins, is_third_party
from pqcheckup.net.scan import parse_target, scan_endpoints
from pqcheckup.risk.engine import build_report

_GRADE_ORDER = ("A", "B", "C", "D", "F")
_HTML_MAX_BYTES = 512 * 1024
_MAX_REDIRECTS = 2
HtmlFetcher = Callable[[str, ScanOptions], str]


@dataclass(frozen=True)
class GraphNode:
    host: str
    port: int
    source: str  # "page" for the primary site, else how the page referenced it
    third_party: bool
    reachable: bool
    post_quantum: bool | None  # None when not reachable / not gradeable
    grade: str  # A-F, or "?" when not gradeable


@dataclass(frozen=True)
class ConnectionGraph:
    primary: GraphNode
    origins: list[GraphNode]
    weakest_grade: str  # worst grade among gradeable nodes

    @property
    def nodes(self) -> list[GraphNode]:
        return [self.primary, *self.origins]

    @property
    def not_pq(self) -> list[GraphNode]:
        return [n for n in self.nodes if n.reachable and n.post_quantum is False]


def _redirect_target(cur_host: str, cur_path: str, location: str) -> tuple[str, str] | None:
    """Where a 3xx ``Location`` points, if it is an https URL on the same site; else ``None``.

    Only same-registrable-domain hops are followed (apex->www, http->https landing), so the fetch
    cannot be bounced to an unrelated host. The IP is still re-resolved and pinned on the next hop.
    """
    if not location:
        return None
    absolute = urljoin(f"https://{cur_host}{cur_path}", location.strip())
    parts = urlsplit(absolute)
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https" or not host or is_third_party(cur_host, host):
        return None
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if any(c in path for c in " \r\n\t") or len(path) > 2048:
        return None
    return host, path


def _default_fetch(host: str, options: ScanOptions) -> str:
    """Fetch a home page's HTML, following up to ``_MAX_REDIRECTS`` same-site https redirects."""
    cur_host, path = host, "/"
    seen: set[tuple[str, str]] = set()
    for _ in range(_MAX_REDIRECTS + 1):
        if (cur_host, path) in seen:
            return ""
        seen.add((cur_host, path))
        try:
            resp = fetch_https(
                cur_host, path, options, max_bytes=_HTML_MAX_BYTES, accept="text/html"
            )
        except (PqcheckupError, OSError):
            return ""
        if resp.status is None:
            return ""
        if 300 <= resp.status < 400:
            location = next((v for k, v in resp.headers if k.lower() == "location"), "")
            nxt = _redirect_target(cur_host, path, location)
            if nxt is None:
                return ""
            cur_host, path = nxt
            continue
        return resp.body.decode("utf-8", errors="replace")
    return ""


def _pq_of(ep: EndpointResult) -> tuple[bool, bool | None]:
    """``(reachable, post_quantum)`` from an endpoint's TLS result."""
    from pqcheckup.models import KexStatus

    tls = ep.tls
    if tls is None or not tls.reachable or tls.kex_status == KexStatus.UNREACHABLE:
        return False, None
    return True, tls.kex_status == KexStatus.PQ_DEFAULT


def _worst(grades: list[str]) -> str:
    gradeable = [g for g in grades if g in _GRADE_ORDER]
    if not gradeable:
        return "?"
    return max(gradeable, key=_GRADE_ORDER.index)


def scan_connection_graph(
    domain: str,
    options: ScanOptions = ScanOptions(),
    *,
    max_origins: int = 12,
    html_fetcher: HtmlFetcher | None = None,
) -> ConnectionGraph:
    """Scan ``domain`` and the external origins its home page references.

    Raises ``InvalidTarget``/``TargetRejected`` for unusable ``domain`` text.
    """
    allow_ip = options.ip_policy == IpPolicy.ANY
    primary = parse_target(domain, default_port=options.tls_port, allow_ip=allow_ip)
    fetch = html_fetcher or _default_fetch
    html = fetch(primary.host, options)
    origins = extract_origins(
        primary.host, html, base_scheme="https", max_origins=max(0, max_origins)
    )

    specs: list[TargetSpec] = [primary, *(TargetSpec(host=o.host, port=o.port) for o in origins)]
    endpoints = scan_endpoints(specs, options)
    report = build_report(endpoints, None, options)
    grades = {host: gr.grade.value for host, gr in report.summary.domain_grades.items()}

    source_of = {(o.host, o.port): o.source for o in origins}
    nodes: dict[tuple[str, int], GraphNode] = {}
    for ep in endpoints:
        key = (ep.host, ep.port)
        reachable, pq = _pq_of(ep)
        is_primary = key == (primary.host, primary.port)
        nodes[key] = GraphNode(
            host=ep.host,
            port=ep.port,
            source="page" if is_primary else source_of.get(key, "resource"),
            third_party=False if is_primary else is_third_party(primary.host, ep.host),
            reachable=reachable,
            post_quantum=pq,
            grade=grades.get(f"{ep.host}:{ep.port}", "?"),
        )

    primary_node = nodes.get(
        (primary.host, primary.port),
        GraphNode(primary.host, primary.port, "page", False, False, None, "?"),
    )
    origin_nodes = [nodes[(o.host, o.port)] for o in origins if (o.host, o.port) in nodes]
    weakest = _worst([n.grade for n in [primary_node, *origin_nodes]])
    return ConnectionGraph(primary=primary_node, origins=origin_nodes, weakest_grade=weakest)
