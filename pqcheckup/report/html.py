"""HTML report (IMPLEMENTATION_PLAN.md §7.6, PLAN.md §7.1). Owner: workstream C.

Standard library only. Every dynamic value goes through :func:`html.escape`. The output has no
``<script>``, no ``style=`` attributes, no event handlers and no external resources; links are
plain ``<a href>`` with ``rel="noopener noreferrer"``. ``standalone=True`` embeds
``assets/report.css`` in one ``<style>``; the fragment has no ``<style>``.

``audience`` is ``"cli"`` (default: command line, Action, API) or ``"web"`` (the hosted service).
Only a few hints differ: the CLI wording names flags (``--ssh``), the web wording names the form
options.
"""

from __future__ import annotations

import html
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from functools import cache
from importlib import resources
from typing import NamedTuple

from pqcheckup import constants
from pqcheckup.models import (
    CodeScanResult,
    DeadlineView,
    EndpointResult,
    Finding,
    GradeResult,
    GroupSupport,
    KexStatus,
    ProbeResult,
    RemediationView,
    Report,
)
from pqcheckup.report import AUDIENCES, copy, scanned_at

__all__ = ["SECTION_IDS", "render_html", "report_css"]

SECTION_IDS = (
    "summary",
    "actions",
    "deadlines",
    "endpoints",
    "ssh",
    "code",
    "inventory",
    "grading",
    "methodology",
    "glossary",
)
_KEX_RULES = (
    "TLS-PQ-OK",
    "TLS-PQ-NOT-PREFERRED",
    "TLS-PQ-OBSOLETE-ONLY",
    "TLS-KEX-CLASSICAL",
    "TLS-NO-TLS13",
    "TLS-INCONCLUSIVE",
    "TLS-UNREACHABLE",
)
_BACKTICK = re.compile(r"`([^`]+)`")
_SLUG = re.compile(r"[^a-z0-9]+")
_GROUP_KIND_TEXT = {
    "pq_standard": "Post-quantum (standard)",
    "pq_obsolete": "Post-quantum (pre-standard draft)",
    "pq_draft": "Post-quantum (draft)",
    "classical": "Classical",
}
_SUPPORT_TEXT = {
    GroupSupport.SUPPORTED: ("Supported", "yes"),
    GroupSupport.NOT_SUPPORTED: ("Not supported", "no"),
    GroupSupport.INCONCLUSIVE: ("Inconclusive", "muted"),
    GroupSupport.NOT_TESTED: ("Not tested", "muted"),
}


@cache
def report_css() -> str:
    return resources.files("pqcheckup.report").joinpath("assets/report.css").read_text("utf-8")


# --------------------------------------------------------------------------- helpers
def e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def inline(text: str) -> str:
    """Escape, then turn `backticks` into <code>."""
    return _BACKTICK.sub(r"<code>\1</code>", e(text))


def link(url: str, text: str) -> str:
    if url.startswith("https://"):
        return f'<a href="{e(url)}" rel="noopener noreferrer">{e(text)}</a>'
    return e(text)


def anchor(fragment: str, text: str) -> str:
    return f'<a href="#{e(fragment)}" rel="noopener noreferrer">{e(text)}</a>'


def slug(text: str) -> str:
    return _SLUG.sub("-", text.lower()).strip("-")


def badge(grade: str, *, big: bool = False) -> str:
    cls = "ng" if grade == "?" else grade.lower()
    size = " grade-big" if big else ""
    label = "Not graded" if grade == "?" else f"Grade {grade}"
    return f'<span class="grade grade-{cls}{size}" title="{e(label)}">{e(grade)}</span>'


def sev(severity: str) -> str:
    return f'<span class="sev sev-{e(severity)}">{e(severity.capitalize())}</span>'


def yes_no(value: bool | None) -> str:
    if value is None:
        return '<span class="muted">Unknown</span>'
    return '<span class="yes">Yes</span>' if value else '<span class="no">No</span>'


class Row(NamedTuple):
    """A table row with a CSS class (cells are already-escaped HTML)."""

    cells: Sequence[str]
    cls: str = ""


Cells = Sequence[str] | Row


def table(headers: Sequence[str], rows: Iterable[Cells], *, classes: str = "") -> str:
    """``rows`` cells are already-escaped HTML; pass a :class:`Row` to add a row class."""
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    body: list[str] = []
    for row in rows:
        cells, cls = (row.cells, row.cls) if isinstance(row, Row) else (row, "")
        attr = f' class="{e(cls)}"' if cls else ""
        body.append(f"<tr{attr}>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
    cls_attr = f' class="{e(classes)}"' if classes else ""
    return (
        f'<div class="table-wrap"><table{cls_attr}><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(body)}</tbody></table></div>"
    )


def ul(items: Iterable[str], cls: str = "") -> str:
    attr = f' class="{e(cls)}"' if cls else ""
    inner = "".join(f"<li>{i}</li>" for i in items)
    return f"<ul{attr}>{inner}</ul>" if inner else ""


def sources_html(sources: Sequence[Mapping[str, str]], label: str = "") -> str:
    parts = [link(s.get("url", ""), s.get("title", "") or s.get("url", "")) for s in sources]
    text = "; ".join(p for p in parts if p)
    if label:
        text += f" {e(copy.REPORTED_LABEL)}"
    return text


def fmt_timestamp(ts: str) -> str:
    return f"{copy.fmt_date(ts)}, {ts[11:16]} UTC" if len(ts) >= 16 else e(ts)


def _target_findings(report: Report, target: str) -> list[Finding]:
    return [f for f in report.findings if f.target == target]


def _ep_key(ep: EndpointResult) -> str:
    return f"{ep.host}:{ep.port}"


# --------------------------------------------------------------------------- header
def _header(report: Report) -> str:
    s = report.summary
    rows: list[list[str]] = []
    for ep in report.endpoints:
        key = _ep_key(ep)
        gr = s.domain_grades.get(key)
        grade = gr.grade.value if gr else "?"
        verdict = copy.target_verdict(ep, grade, gr.caps if gr else [])
        rows.append([anchor(f"ep-{slug(key)}", key), badge(grade), e(verdict)])
    if report.code is not None and s.code_grade is not None:
        rows.append(
            [
                anchor("code", f"Code: {report.code.root_label}"),
                badge(s.code_grade.grade.value),
                e(s.code_grade.reasons[0] if s.code_grade.reasons else ""),
            ]
        )
    targets = table(["Target", "Grade", "Verdict"], rows, classes="targets") if rows else ""
    return (
        '<header class="report-header">'
        '<p class="brand">Post-Quantum Checkup</p>'
        "<h1>Post-quantum readiness report</h1>"
        f'<p class="meta">Scanned {e(fmt_timestamp(scanned_at(report)))}. '
        f"Scan ID <code>{e(report.scan_id)}</code>.</p>"
        f'<div class="overall">{badge(s.overall_grade.value, big=True)}'
        f"<p>{e(s.headline)}</p></div>"
        f"{targets}</header>"
    )


# --------------------------------------------------------------------------- 2. summary
def _summary(report: Report) -> str:
    sentences = " ".join(copy.short_version(report))
    rems = {r.id: r for r in report.remediations}
    items: list[str] = []
    for ta in report.summary.top_actions:
        rem = rems.get(ta.remediation_id)
        if rem is None:
            continue
        label = copy.verification_label(rem.verification, rem.reviewed)
        count = "1 finding" if ta.finding_count == 1 else f"{ta.finding_count} findings"
        items.append(
            f"{anchor(f'fix-{ta.remediation_id}', ta.title)} "
            f'<span class="effort">{e(copy.effort_label(rem.effort))}</span> '
            f'<span class="vlabel vlabel-{e(rem.verification.lower())}">{e(label)}</span> '
            f'<span class="muted">({e(count)})</span>'
        )
    actions = (
        '<h3>Top actions</h3><ol class="top-actions">'
        + "".join(f"<li>{i}</li>" for i in items)
        + "</ol>"
        if items
        else "<p>No action needed right now.</p>"
    )
    return (
        f'<section id="summary"><h2>The short version</h2><p>{e(sentences)}</p>{actions}</section>'
    )


# --------------------------------------------------------------------------- 3. actions
def _looks_like_command(text: str) -> bool:
    return not text.rstrip().endswith(".") and not text.startswith(("Scan ", "Check "))


def _card(rem: RemediationView, findings: Mapping[str, Finding]) -> str:
    linked = [findings[i] for i in rem.finding_ids if i in findings]
    shown = linked[:8]
    wrong = [
        f"<strong>{e(f.target)}</strong>: {e(f.title)}"
        + (' <span class="urgent">Urgent</span>' if f.urgent else "")
        for f in shown
    ]
    if len(linked) > len(shown):
        wrong.append(e(f"and {len(linked) - len(shown)} more"))
    why = copy.why_it_matters(linked[0].category, linked[0].rule_id) if linked else ""
    label = copy.verification_label(rem.verification, rem.reviewed)
    parts = [
        f'<article class="card" id="fix-{e(rem.id)}">',
        f"<h3>{e(rem.title)}</h3>",
        '<p class="labels">'
        f'<span class="effort">{e(copy.effort_label(rem.effort))}</span>'
        f'<span class="vlabel vlabel-{e(rem.verification.lower())}">{e(label)}</span></p>',
        f"<h4>What's wrong</h4>{ul(wrong)}",
    ]
    if why:
        parts.append(f"<h4>Why it matters</h4><p>{e(why)}</p>")
    parts.append(
        "<h4>Do this</h4><ol>" + "".join(f"<li>{inline(s)}</li>" for s in rem.steps) + "</ol>"
    )
    if rem.config:
        lang = slug(rem.config_lang or "text")
        parts.append(f'<pre><code class="lang-{e(lang)}">{e(rem.config)}</code></pre>')
        snippet = copy.snippet_label(rem.config_verification, rem.reviewed)
        parts.append(f'<p class="snippet-label">{e(snippet)}</p>')
    if rem.verify:
        checks = [
            f"<code>{e(v)}</code>" if _looks_like_command(v) else inline(v) for v in rem.verify
        ]
        parts.append(f"<h4>Check it worked</h4>{ul(checks)}")
    if rem.pitfalls:
        parts.append(f"<h4>Watch out</h4>{ul(inline(p) for p in rem.pitfalls)}")
    if rem.sources:
        parts.append(f'<p class="sources">Sources: {sources_html(rem.sources)}</p>')
    parts.append("</article>")
    return "".join(parts)


def _actions(report: Report) -> str:
    by_id = {f.id: f for f in report.findings}
    cards = "".join(_card(r, by_id) for r in report.remediations)
    if not cards:
        cards = "<p>Nothing to fix right now.</p>"
    intro = (
        "<p>One card per fix, most important first. Each card says how sure we are of its "
        "instructions.</p>"
    )
    return f'<section id="actions"><h2>Fix these first</h2>{intro}{cards}</section>'


# --------------------------------------------------------------------------- 4. deadlines
def _deadlines(report: Report) -> str:
    frameworks = report.options.frameworks
    scope = (
        "Showing deadlines from every framework we track that relate to this result."
        if "all" in frameworks
        else f"Showing: {', '.join(frameworks)}."
    )

    def row_for(d: DeadlineView) -> Cells:
        # Three columns keep rows short on A4 and phones: requirement and audience sit under
        # the rule name instead of in their own narrow, tall columns.
        rule = f"<strong>{e(d.title)}</strong>"
        if d.label:
            rule += f" {e(copy.REPORTED_LABEL)}"
        rule += f'<br><span class="muted">{e(d.jurisdiction)}. {e(d.requirement)}'
        if d.applies_to:
            rule += f" Applies to: {e(d.applies_to)}."
        rule += "</span>"
        return [
            e(copy.deadline_when(d.date, d.days_remaining, d.date_text)),
            rule,
            sources_html(d.sources),
        ]

    upcoming = [row_for(d) for d in report.deadlines if d.days_remaining >= 0]
    in_force = [Row(row_for(d), "past") for d in report.deadlines if d.days_remaining < 0]
    headers = ["Date", "Rule and what it requires", "Source"]
    parts: list[str] = []
    if upcoming:
        parts.append(table(headers, upcoming))
    if in_force:
        parts.append(f"<h3>Already in force ({len(in_force)})</h3>{table(headers, in_force)}")
    body = "".join(parts) or "<p>No tracked deadline matches this scan.</p>"
    note = (
        '<p class="note">Rules marked (reported) come from secondary sources. '
        "Check the official text before relying on them.</p>"
    )
    return (
        f'<section id="deadlines"><h2>Deadlines that apply to you</h2><p>{e(scope)}</p>'
        f"{body}{note}</section>"
    )


# --------------------------------------------------------------------------- 5. endpoints
def _realistic_text(ep: EndpointResult) -> str:
    tls = ep.tls
    if tls is None:
        return "Not run."
    st = tls.realistic_status
    if st == "ok":
        chosen = tls.preferred_group_name or "an unknown group"
        return (
            "A browser-like hello with a real ML-KEM-768 key share worked. "
            f"The server chose {chosen}."
        )
    if st == "failed":
        return (
            "A browser-like hello with a real ML-KEM-768 key share failed twice. "
            "Something may drop large handshakes."
        )
    reason = {
        "skipped:mlkem-unavailable": "ML-KEM was not available on the scanning machine",
        "skipped:disabled": "it was turned off for this scan",
        "skipped:no-tls13": "the server does not support TLS 1.3",
        "skipped:budget": "the time budget ran out",
    }.get(st, st)
    return f"Not run: {reason}."


def _probe_rows(probes: Iterable[ProbeResult | None]) -> list[list[str]]:
    rows: list[list[str]] = []
    for p in probes:
        if p is None:
            continue
        group = constants.TLS_GROUPS.get(p.selected_group or -1, (None,))[0]
        alert = constants.ALERTS.get(p.alert, str(p.alert)) if p.alert is not None else ""
        rows.append(
            [
                f"<code>{e(p.name)}</code>",
                e(p.outcome),
                e(group or (f"0x{p.selected_group:04x}" if p.selected_group else "")),
                e(alert),
                f'<span class="num">{e(p.elapsed_ms)}</span>',
                e(p.detail),
            ]
        )
    return rows


def _endpoint(report: Report, ep: EndpointResult) -> str:
    key = _ep_key(ep)
    gr: GradeResult | None = report.summary.domain_grades.get(key)
    grade = gr.grade.value if gr else "?"
    findings = _target_findings(report, key)
    kex = next((f for f in findings if f.rule_id in _KEX_RULES), None)
    parts = [
        f'<article class="endpoint" id="ep-{e(slug(key))}">',
        f"<h3>{e(key)} {badge(grade)}</h3>",
    ]
    if kex is not None:
        parts.append(f'<p class="verdict">{e(kex.message)}</p>')
    if gr and gr.reasons:
        parts.append(ul(e(r) for r in gr.reasons))
    tls = ep.tls
    if tls is not None and tls.reachable:
        pref = tls.preferred_group_name or "unknown"
        parts.append(
            "<h4>Key exchange: what browsers get</h4>"
            "<p>Server's choice when offered X25519MLKEM768 and x25519: "
            f"<strong>{e(pref)}</strong>.</p>"
        )
        rows: list[Cells] = []
        for g in tls.groups:
            text, cls = _SUPPORT_TEXT.get(g.support, (str(g.support), "muted"))
            row = [
                f'<code>{e(g.name)}</code> <span class="muted">0x{g.code:04x}</span>',
                e(_GROUP_KIND_TEXT.get(g.kind, g.kind)),
                f'<span class="{cls}">{e(text)}</span>',
            ]
            hit = g.support == GroupSupport.SUPPORTED and g.kind.startswith("pq")
            rows.append(Row(row, "hit") if hit else row)
        if rows:
            parts.append(table(["Group", "Type", "Result"], rows, classes="matrix"))
        v = tls.versions
        parts.append(
            "<h4>TLS versions</h4>"
            + table(
                ["Version", "Accepted"],
                [
                    ["TLS 1.3", yes_no(v.tls1_3)],
                    ["TLS 1.2", yes_no(v.tls1_2)],
                    [
                        "TLS 1.1",
                        yes_no(v.tls1_1) if not v.tls1_1 else '<span class="bad">Yes</span>',
                    ],
                    [
                        "TLS 1.0",
                        yes_no(v.tls1_0) if not v.tls1_0 else '<span class="bad">Yes</span>',
                    ],
                ],
            )
        )
        parts.append(f"<h4>Realistic client test</h4><p>{e(_realistic_text(ep))}</p>")
    h3_text = copy.http3_summary(ep)
    if h3_text:
        parts.append(f"<h4>HTTP/3 (QUIC)</h4><p>{e(h3_text)}</p>")
    cert = ep.cert
    if cert is not None and cert.chain:
        rows = []
        for c in sorted(cert.chain, key=lambda c: c.position):
            days = c.days_remaining
            rows.append(
                [
                    e(c.position),
                    e(c.subject),
                    e(c.issuer),
                    e(copy.cert_alg_text(c)),
                    e(c.signature_algorithm),
                    e(copy.fmt_date(c.not_after)),
                    f'<span class="{"bad" if days < 15 else "num"}">{e(days)}</span>',
                ]
            )
        trust = {
            True: "Trusted by the standard public CA list.",
            False: "Not trusted by the standard public CA list.",
            None: "",
        }[cert.trusted]
        parts.append(
            "<h4>Certificate chain</h4>"
            + table(
                ["#", "Subject", "Issuer", "Key", "Signature", "Valid until", "Days left"], rows
            )
            + (f"<p>{e(trust)}</p>" if trust else "")
        )
    elif cert is not None and cert.error:
        parts.append(
            f"<h4>Certificate chain</h4><p>We could not read the certificate: {e(cert.error)}</p>"
        )
    if ep.platforms:
        items = [
            f"<strong>{e(p.name)}</strong> ({e(copy.layer_label(p.layer))}"
            + (f", version {e(p.version)}" if p.version else "")
            + f", {e(p.confidence)} confidence). Evidence: <code>{e(p.evidence)}</code>"
            for p in ep.platforms
        ]
        parts.append(f"<h4>Detected platform</h4>{ul(items)}")
    else:
        parts.append(
            "<h4>Detected platform</h4><p>We could not tell which software runs this site. "
            "The advice is generic.</p>"
        )
    shown = [f for f in findings if not f.rule_id.startswith("SSH-")]
    if shown:
        rows = [
            [
                sev(f.severity),
                f"<strong>{e(f.title)}</strong>"
                + (' <span class="urgent">Urgent</span>' if f.urgent else ""),
                e(f.message),
            ]
            for f in shown
        ]
        parts.append("<h4>Findings</h4>" + table(["Severity", "Finding", "Details"], rows))
    if tls is not None:
        probes: list[ProbeResult | None] = [tls.control]
        probes += [g.probe for g in tls.groups]
        probes += [tls.preference, tls.realistic, *tls.legacy_probes]
        probes += ep.http3.probes if ep.http3 is not None else []
        probe_rows = _probe_rows(probes)
        extra = ""
        if ep.http_headers:
            extra = "<h4>Server headers</h4>" + table(
                ["Header", "Value"],
                [[f"<code>{e(k)}</code>", e(v)] for k, v in ep.http_headers.items()],
            )
        h3_error = [f"HTTP/3: {ep.http3.error}"] if ep.http3 is not None and ep.http3.error else []
        errors = ul(e(x) for x in [*tls.errors, *h3_error, *([ep.error] if ep.error else [])])
        parts.append(
            "<details><summary>Raw probe log</summary>"
            f"<p>IP address tested: <code>{e(ep.ip or 'unknown')}</code>. "
            f"Scan took {e(ep.duration_ms)} ms.</p>"
            + table(["Probe", "Outcome", "Selected group", "Alert", "ms", "Detail"], probe_rows)
            + extra
            + errors
            + "</details>"
        )
    parts.append("</article>")
    return "".join(parts)


def _endpoints(report: Report) -> str:
    if not report.endpoints:
        body = "<p>No websites were scanned.</p>"
    else:
        body = "".join(_endpoint(report, ep) for ep in report.endpoints)
    return f'<section id="endpoints"><h2>Your website</h2>{body}</section>'


# --------------------------------------------------------------------------- 6. ssh
def _ssh_not_scanned(report: Report, audience: str) -> str:
    if audience == "web":
        if not report.endpoints:  # a code upload: there is no SSH option to point to
            return "<p>SSH was not scanned.</p>"
        return "<p>SSH was not scanned. Tick “Also check the SSH server” to include it.</p>"
    return "<p>SSH was not scanned. Use <code>--ssh</code> to include it.</p>"


def _ssh(report: Report, audience: str = "cli") -> str:
    blocks: list[str] = []
    for ep in report.endpoints:
        ssh = ep.ssh
        if ssh is None:
            continue
        head = f"<h3>{e(ep.host)} port {e(ssh.port)}</h3>"
        if not ssh.reachable:
            blocks.append(
                f'<div class="sshbox">{head}<p>{e(copy.msg_ssh_unreachable(ep.host, ssh.port))}</p>'
                + (f'<p class="muted">{e(ssh.error)}</p>' if ssh.error else "")
                + "</div>"
            )
            continue
        software = ssh.software or "not identified"
        if ssh.software_version:
            software += f" {ssh.software_version}"
        kex_items = []
        for k in ssh.kex_algorithms:
            if k in constants.SSH_PSEUDO_KEX:
                continue
            if k in constants.SSH_PQ_KEX:
                kex_items.append(f'<span class="pq"><code>{e(k)}</code> (post-quantum)</span>')
            elif k in constants.SSH_WEAK_KEX_HIGH or k in constants.SSH_WEAK_KEX_MEDIUM:
                kex_items.append(f'<code>{e(k)}</code> <span class="bad">(weak)</span>')
            else:
                kex_items.append(f"<code>{e(k)}</code>")
        host_items = [
            f"<code>{e(h)}</code>"
            + (' <span class="bad">(weak)</span>' if h in ssh.weak_host_keys else "")
            for h in ssh.host_key_algorithms
        ]
        target = _ep_key(ep)
        ssh_findings = [f for f in _target_findings(report, target) if f.rule_id.startswith("SSH-")]
        notes = ""
        mac = next((f for f in ssh_findings if f.rule_id == "SSH-MACOS-CLIENT-CLASSICAL"), None)
        if mac is not None:
            notes = (
                f"<h4>Note for Mac users</h4><p>{e(mac.message)} "
                f"{anchor('fix-macos.ssh_client_pq_first', 'See the fix.')}</p>"
            )
        rows = [
            [sev(f.severity), f"<strong>{e(f.title)}</strong>", e(f.message)] for f in ssh_findings
        ]
        blocks.append(
            f'<div class="sshbox">{head}'
            f"<p>Banner: <code>{e(ssh.banner or '')}</code>. Software: {e(software)}.</p>"
            f"<h4>Key exchange, in the server's order</h4>{ul(kex_items, 'algs')}"
            f"<h4>Host keys</h4>{ul(host_items, 'algs')}"
            f"{notes}"
            + (table(["Severity", "Finding", "Details"], rows) if rows else "")
            + "</div>"
        )
    body = "".join(blocks) or _ssh_not_scanned(report, audience)
    return f'<section id="ssh"><h2>Your SSH server</h2>{body}</section>'


# --------------------------------------------------------------------------- 7. code
def _code(report: Report) -> str:
    code: CodeScanResult | None = report.code
    if code is None:
        return '<section id="code"><h2>Your code</h2><p>Code was not scanned.</p></section>'
    st = code.stats
    parts = [
        f"<p>Scanned <strong>{e(code.root_label)}</strong>: read {e(st.files_scanned)} of "
        f"{e(st.files_seen)} files in {e(st.duration_ms)} ms."
        + (" The scan stopped early, so some files were not read." if st.truncated else "")
        + "</p>"
    ]
    if report.summary.code_grade:
        parts.append(ul(e(r) for r in report.summary.code_grade.reasons))
    findings = code.findings
    by_cat = Counter(f.category.value for f in findings)
    by_ctx = Counter(f.context.value for f in findings)
    if findings:
        parts.append(
            "<h4>Counts</h4>"
            + table(["Category", "Findings"], [[e(k), e(v)] for k, v in sorted(by_cat.items())])
            + table(["Context", "Findings"], [[e(k), e(v)] for k, v in sorted(by_ctx.items())])
        )
        rows = []
        for f in findings:
            loc = f.location
            where = f"{loc.path}:{loc.line}" if loc and loc.line else (loc.path if loc else "")
            detail = e(f.message)
            if f.snippet:
                detail += f"<br><code>{e(f.snippet)}</code>"
            rows.append(
                [
                    f"<code>{e(where)}</code>",
                    sev(f.severity),
                    f"<strong>{e(f.title)}</strong>"
                    + (' <span class="urgent">Urgent</span>' if f.urgent else ""),
                    e(f.confidence),
                    e(f.context),
                    detail,
                ]
            )
        parts.append(
            "<h4>Findings</h4>"
            + table(["File", "Severity", "Finding", "Confidence", "Context", "Details"], rows)
        )
    else:
        parts.append("<p>No cryptography findings in the files we could read.</p>")
    if code.key_material:
        rows = [
            [
                f"<code>{e(k.path)}{':' + e(k.line) if k.line else ''}</code>",
                e(k.kind.replace("_", " ")),
                e(k.algorithm or "unknown"),
                e(k.key_size or k.curve or ""),
                e({True: "Yes", False: "No", None: "Unknown"}[k.encrypted]),
                f"<code>{e((k.fingerprint_sha256 or '')[:16])}</code>",
            ]
            for k in code.key_material
        ]
        parts.append(
            "<h4>Keys and certificates found</h4>"
            "<p>Metadata only. Post-Quantum Checkup never copies key material into a report.</p>"
            + table(["File", "Kind", "Algorithm", "Size", "Encrypted", "Fingerprint"], rows)
        )
    if code.manifests:
        parts.append(
            "<h4>Dependencies</h4><p>Manifests read:</p>"
            + ul(f"<code>{e(m)}</code>" for m in code.manifests)
        )
    if code.skipped_entries:
        parts.append(
            f"<details><summary>{e(len(code.skipped_entries))} files skipped</summary>"
            + ul(e(s) for s in code.skipped_entries)
            + "</details>"
        )
    return f'<section id="code"><h2>Your code</h2>{"".join(parts)}</section>'


# --------------------------------------------------------------------------- 8. inventory
def _inventory(report: Report) -> str:
    proto, groups, suites, certs, ssh = [], [], [], [], []
    for ep in report.endpoints:
        key = e(_ep_key(ep))
        tls = ep.tls
        if tls is not None and tls.reachable:
            v = tls.versions
            proto.append(
                [key, yes_no(v.tls1_3), yes_no(v.tls1_2), yes_no(v.tls1_1), yes_no(v.tls1_0)]
            )
            sup = [g.name for g in tls.groups if g.support == GroupSupport.SUPPORTED]
            if tls.preferred_group_name and tls.preferred_group_name not in sup:
                sup.append(tls.preferred_group_name)
            groups.append(
                [key, e(", ".join(sup) or "none confirmed"), e(tls.preferred_group_name or "")]
            )
        if ep.cert is not None:
            if ep.cert.negotiated_cipher:
                suites.append(
                    [key, e(ep.cert.negotiated_protocol or ""), e(ep.cert.negotiated_cipher)]
                )
            for c in sorted(ep.cert.chain, key=lambda c: c.position):
                certs.append(
                    [key, e(c.position), e(copy.cert_alg_text(c)), e(c.signature_algorithm)]
                )
        if ep.ssh is not None and ep.ssh.reachable:
            kex = [k for k in ep.ssh.kex_algorithms if k not in constants.SSH_PSEUDO_KEX]
            ssh.append([key, e(", ".join(kex)), e(", ".join(ep.ssh.host_key_algorithms))])
    parts = [
        f"<p>{e(copy.INVENTORY_NOTE)}</p>",
        f"<p>Download the CBOM file (<code>{e(constants.OUTPUT_FILENAMES['cbom'])}</code>) "
        "for a machine-readable copy in CycloneDX 1.6.</p>",
    ]
    if proto:
        parts.append(
            "<h3>Protocols</h3>"
            + table(["Target", "TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"], proto)
        )
    if groups:
        parts.append(
            "<h3>Key-exchange groups</h3>" + table(["Target", "Supported", "Preferred"], groups)
        )
    if suites:
        # Only the suite our certificate handshake agreed on, not every suite the server accepts.
        parts.append(
            "<h3>Negotiated cipher suite</h3>"
            + table(["Target", "Protocol", "Cipher suite"], suites)
        )
    if certs:
        parts.append(
            "<h3>Certificate algorithms</h3>" + table(["Target", "#", "Key", "Signature"], certs)
        )
    if ssh:
        parts.append(
            "<h3>SSH algorithms</h3>" + table(["Target", "Key exchange", "Host keys"], ssh)
        )
    if report.code is not None:
        counts: Counter[str] = Counter()
        cats: dict[str, str] = {}
        for f in report.code.findings:
            if f.algorithm:
                counts[f.algorithm] += 1
                cats.setdefault(f.algorithm, f.category.value)
        if counts:
            rows = [[e(a), e(n), e(cats[a])] for a, n in sorted(counts.items())]
            parts.append(
                "<h3>Algorithms in code</h3>"
                + table(["Algorithm", "Occurrences", "Category"], rows)
            )
    return f'<section id="inventory"><h2>Cryptographic inventory</h2>{"".join(parts)}</section>'


# --------------------------------------------------------------------------- 9. grading
def _grading(report: Report) -> str:
    from pqcheckup.risk.grading import RUBRIC_BASE, RUBRIC_CAPS, RUBRIC_CODE

    statuses = {
        (ep.tls.kex_status if ep.tls else KexStatus.UNREACHABLE).value for ep in report.endpoints
    }
    caps = {c.id for g in report.summary.domain_grades.values() for c in g.caps}
    base_rows: list[Cells] = []
    for row in RUBRIC_BASE:
        hit = any(s in row["status"].split(" / ") for s in statuses)
        cells = [f"<code>{e(row['status'])}</code>", e(row["meaning"]), badge(row["grade"])]
        base_rows.append(Row(cells, "hit") if hit else cells)
    cap_rows: list[Cells] = []
    for row in RUBRIC_CAPS:
        cells = [f"<code>{e(row['id'])}</code>", e(row["trigger"]), badge(row["max_grade"])]
        cap_rows.append(Row(cells, "hit") if row["id"] in caps else cells)
    code_grade = report.summary.code_grade.grade.value if report.summary.code_grade else None
    code_rows: list[Cells] = []
    for row in RUBRIC_CODE:
        cells = [e(row["condition"]), e(row["examples"]), badge(row["grade"])]
        code_rows.append(Row(cells, "hit") if row["grade"] == code_grade else cells)
    return (
        '<section id="grading"><h2>How we graded</h2>'
        f"<p>Rubric version {e(constants.RUBRIC_VERSION)}. "
        "Highlighted rows apply to this report.</p>"
        "<h3>Step 1: base grade from key exchange</h3>"
        + table(["Status", "Meaning", "Base"], base_rows)
        + "<h3>Step 2: caps</h3><p>Each cap that applies limits the grade. "
        "The final grade is the worst of the base and all caps.</p>"
        + table(["Cap", "Trigger", "At most"], cap_rows)
        + "<p>Classical certificate signatures do not lower the grade. "
        "No browser-trusted post-quantum certificate exists yet.</p>"
        + "<h3>Code grade</h3><p>Only production, config and manifest files count. "
        "The first matching row wins.</p>"
        + table(["Condition", "Examples", "Grade"], code_rows)
        + "<p>The overall grade is the worst graded result. "
        "The urgent flag never changes a grade.</p>" + "</section>"
    )


# --------------------------------------------------------------------------- 10-11
def _mosca_hint(report: Report, audience: str) -> str:
    if audience == "web":
        if not report.endpoints:  # code uploads have no shelf-life option
            return (
                "Code uploads do not ask how long your data must stay secret, so no finding is "
                "marked Urgent."
            )
        return (
            "Tell us how long your data must stay secret (the “How long must data sent to this "
            "site stay secret?” option) to flag urgent key-exchange findings. This uses Mosca's "
            "inequality."
        )
    return (
        "Tell us how long your data must stay secret (--shelf-life) to flag urgent "
        "key-exchange findings. This uses Mosca's inequality."
    )


def _methodology(report: Report, audience: str = "cli") -> str:
    m = report.methodology
    probes = m.get("probes")
    limits = m.get("limitations")
    probes = probes if isinstance(probes, list) else list(copy.PROBES)
    limits = limits if isinstance(limits, list) else list(copy.LIMITATIONS)
    mosca = m.get("mosca", {})
    shelf = report.options.shelf_life_years
    horizon = report.options.horizon_year
    if shelf is not None and isinstance(mosca, dict):
        years = mosca.get("years_until_horizon", "")
        mosca_text = (
            f"You said your data must stay secret for {shelf:g} years. "
            f"There are {years} years left until the end of {horizon}. "
            "Key-exchange findings where that is not enough are marked Urgent."
        )
    else:
        mosca_text = _mosca_hint(report, audience)
    reviewed = copy.fmt_date(report.tool.knowledge_reviewed)
    return (
        '<section id="methodology"><h2>Methodology and limits</h2>'
        "<h3>What we sent</h3>"
        + ul(e(p) for p in probes if isinstance(p, str))
        + "<h3>Limits</h3>"
        + ul(e(x) for x in limits if isinstance(x, str))
        + f"<h3>Urgency</h3><p>{e(mosca_text)}</p>"
        + f"<p>Knowledge base reviewed on {e(reviewed)}.</p></section>"
    )


def _glossary() -> str:
    items = "".join(f"<dt>{e(t)}</dt><dd>{e(d)}</dd>" for t, d in copy.GLOSSARY)
    return f'<section id="glossary"><h2>Glossary</h2><dl class="glossary">{items}</dl></section>'


def _footer(report: Report) -> str:
    project = (
        f" {link(constants.PROJECT_URL, constants.PROJECT_URL)}" if constants.PROJECT_URL else ""
    )
    return (
        '<footer class="report-footer">'
        f"<p>Generated by Post-Quantum Checkup {e(report.tool.version)} on "
        f"{e(fmt_timestamp(report.generated_at))}.{project}</p>"
        "<p>This report is evidence for your own review; it is not a certification.</p>"
        "</footer>"
    )


# --------------------------------------------------------------------------- entry point
def render_body(report: Report, audience: str = "cli") -> str:
    if audience not in AUDIENCES:
        raise ValueError(f"unknown audience {audience!r}; choose from {', '.join(AUDIENCES)}")
    return (
        '<div class="pqck-report">'
        + _header(report)
        + _summary(report)
        + _actions(report)
        + _deadlines(report)
        + _endpoints(report)
        + _ssh(report, audience)
        + _code(report)
        + _inventory(report)
        + _grading(report)
        + _methodology(report, audience)
        + _glossary()
        + _footer(report)
        + "</div>"
    )


def _title(report: Report) -> str:
    targets = [_ep_key(ep) for ep in report.endpoints]
    if report.code is not None:
        targets.append(report.code.root_label)
    shown = ", ".join(targets[:3]) + (" and more" if len(targets) > 3 else "")
    return f"Post-Quantum Checkup report: {shown}" if shown else "Post-Quantum Checkup report"


def render_html(report: Report, *, standalone: bool = True, audience: str = "cli") -> str:
    """Full document with embedded CSS, or (``standalone=False``) a body fragment, no <style>.

    ``audience``: ``"cli"`` names command-line flags, ``"web"`` names the website's options.
    """
    body = render_body(report, audience)
    if not standalone:
        return body
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>{e(_title(report))}</title>"
        f"<style>{report_css()}</style></head>"
        f"<body>{body}</body></html>\n"
    )
