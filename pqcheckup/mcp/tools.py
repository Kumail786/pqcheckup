"""Tool logic for the MCP server, as plain functions over the public API (:mod:`pqcheckup.api`).

Each returns a compact, agent-friendly dict: the A-F grade, a one-line headline, the deadlines that
apply, and the full report as Markdown. No cryptographic logic lives here — it all comes from the
engine via ``api.scan`` / ``api.render`` — so the MCP layer never drifts from the CLI or web app.

Safety: endpoint scans default to ``PUBLIC_ONLY`` (the engine's SSRF guard with IP pinning), so an
agent cannot be steered into probing internal or metadata addresses. A caller that genuinely needs
to check a host on its own network passes ``allow_private=True`` explicitly.
"""

from __future__ import annotations

from typing import Any, TypedDict

from pqcheckup import api
from pqcheckup.models import IpPolicy, ScanOptions

HOSTED_URL = "https://pqcheckup.com"
_MAX_DEADLINES = 8


class Deadline(TypedDict):
    """A compliance deadline that applies to the findings (primary sources only)."""

    title: str
    framework: str
    date: str  # ISO date, YYYY-MM-DD
    days_remaining: int


class WebsiteResult(TypedDict):
    """What ``check_website`` returns."""

    target: str
    hosted_checker: str
    grade: str  # A-F
    headline: str
    deadlines: list[Deadline]
    report_markdown: str


class CodeResult(TypedDict):
    """What ``check_code`` returns."""

    path: str
    hosted_checker: str
    grade: str  # A-F
    headline: str
    deadlines: list[Deadline]
    report_markdown: str


class Origin(TypedDict):
    """One server in a connection graph: the site itself or an origin its page loads."""

    host: str
    port: int
    source: str  # "page" for the site itself, else how the page referenced it
    third_party: bool
    grade: str  # A-F, or "?" when it could not be graded
    post_quantum: bool | None  # None when not reachable or not gradeable
    reachable: bool


class ConnectionsResult(TypedDict):
    """What ``check_connections`` returns."""

    target: str
    hosted_checker: str
    weakest_grade: str
    summary: str
    primary: Origin
    third_parties: list[Origin]
    not_post_quantum: list[str]


def _summarize(report: Any) -> dict[str, Any]:
    summary = report.summary
    deadlines: list[Deadline] = [
        {
            "title": d.title,
            "framework": d.framework,
            "date": d.date,
            "days_remaining": d.days_remaining,
        }
        for d in report.deadlines
        if d.days_remaining >= 0 and d.verification == "primary"
    ][:_MAX_DEADLINES]
    return {
        "grade": summary.overall_grade.value,
        "headline": summary.headline,
        "deadlines": deadlines,
        "report_markdown": api.render(report, "md"),
    }


def check_website(
    domain: str,
    *,
    port: int = 443,
    include_ssh: bool = False,
    allow_private: bool = False,
) -> WebsiteResult:
    """Check whether a website is ready for post-quantum cryptography.

    Returns the A-F grade, a plain-language headline, the compliance deadlines that apply, and the
    full report as Markdown. Scans only public hosts unless ``allow_private`` is set.
    """
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("domain is required (for example 'example.com' or 'example.com:443').")
    policy = IpPolicy.ANY if allow_private else IpPolicy.PUBLIC_ONLY
    options = ScanOptions(
        tls_port=int(port),
        ssh=bool(include_ssh),
        ip_policy=policy,
        include_snippets=False,
    )
    report = api.scan([domain.strip()], options=options)
    return {"target": domain.strip(), "hosted_checker": HOSTED_URL, **_summarize(report)}


def _node(n: Any) -> Origin:
    return {
        "host": n.host,
        "port": n.port,
        "source": n.source,
        "third_party": n.third_party,
        "grade": n.grade,
        "post_quantum": n.post_quantum,
        "reachable": n.reachable,
    }


def check_connections(
    domain: str,
    *,
    max_origins: int = 12,
    allow_private: bool = False,
) -> ConnectionsResult:
    """Check a site AND the external origins its home page loads (CDNs, fonts, analytics, APIs).

    A site can be post-quantum on its own domain yet still pull in resources from other origins that
    are not, which is the real risk surface. Returns the primary site's grade plus each referenced
    origin's grade, the weakest link, and which origins are not post-quantum. Public hosts only
    unless ``allow_private`` is set.
    """
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("domain is required (for example 'example.com').")
    policy = IpPolicy.ANY if allow_private else IpPolicy.PUBLIC_ONLY
    options = ScanOptions(ip_policy=policy, include_snippets=False)
    graph = api.scan_connection_graph(
        domain.strip(), options=options, max_origins=max(0, int(max_origins))
    )
    not_pq = [n.host for n in graph.not_pq if n.third_party]
    if not_pq:
        summary = (
            f"{graph.primary.host} grades {graph.primary.grade}, but "
            f"{len(not_pq)} of {len(graph.origins)} external origins it loads are not "
            f"post-quantum (weakest link: {graph.weakest_grade})."
        )
    else:
        summary = (
            f"{graph.primary.host} grades {graph.primary.grade}; "
            f"{len(graph.origins)} external origins referenced, weakest link {graph.weakest_grade}."
        )
    return {
        "target": domain.strip(),
        "hosted_checker": HOSTED_URL,
        "weakest_grade": graph.weakest_grade,
        "summary": summary,
        "primary": _node(graph.primary),
        "third_parties": [_node(n) for n in graph.origins],
        "not_post_quantum": not_pq,
    }


def check_code(path: str) -> CodeResult:
    """Scan a local directory or ``.zip`` for quantum-vulnerable cryptography.

    Looks at source, configs (nginx, Apache, OpenSSH, OpenSSL, Terraform…), dependencies and
    committed keys. Returns the grade, headline, deadlines and the full Markdown report. The code is
    read in place and never executed.
    """
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path is required (a directory or a .zip file).")
    options = ScanOptions(include_snippets=False)
    report = api.scan(code_path=path.strip(), options=options)
    return {"path": path.strip(), "hosted_checker": HOSTED_URL, **_summarize(report)}
