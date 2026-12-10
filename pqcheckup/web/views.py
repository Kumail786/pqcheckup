"""View models shared by the endpoint and code result pages."""

from __future__ import annotations

import logging
import re
from datetime import UTC, date, datetime
from typing import Any

from markupsafe import Markup
from starlette.responses import Response

from pqcheckup.constants import OUTPUT_FILENAMES
from pqcheckup.models import KexStatus, Report
from pqcheckup.report import scanned_at
from pqcheckup.report.copy import (
    GRADE_MEANINGS,
    PLAIN_GRADE_MEANINGS,
    TCP_NOT_PQ,
    deadline_when,
)
from pqcheckup.web.content import situation_labels
from pqcheckup.web.security import DOWNLOAD_HTML_CSP, ROBOTS_NOINDEX, log_ref

__all__ = [
    "download_response",
    "format_date",
    "format_ts",
    "plain_verdict",
    "reason_check",
    "report_fragment",
    "result_view",
    "verification_label",
]

log = logging.getLogger("pqcheckup.web")

EFFORT_LABELS = {
    "config": "Config change",
    "provider": "Provider setting",
    "upgrade": "Upgrade",
    "replace": "Replace",
}
_MEDIA_TYPES = {
    "html": "text/html; charset=utf-8",
    "json": "application/json",
    "cbom": "application/vnd.cyclonedx+json",
    "sarif": "application/sarif+json",
    "md": "text/markdown; charset=utf-8",
}


def format_date(iso: str) -> str:
    """``2026-12-31`` -> ``31 Dec 2026`` (input returned unchanged if it does not parse)."""
    try:
        d = date.fromisoformat(iso[:10])
    except ValueError:
        return iso
    return f"{d.day} {d.strftime('%b %Y')}"


def format_ts(iso: str | None) -> str:
    """``2026-12-06T12:00:00Z`` -> ``6 Dec 2026, 12:00 UTC``."""
    if not iso:
        return ""
    try:
        dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return iso
    return f"{dt.day} {dt.strftime('%b %Y, %H:%M')} UTC"


def verification_label(verification: str, reviewed: str) -> str:
    if verification == "V":
        return f"Verified against official documentation (reviewed {format_date(reviewed)})"
    return "Confirm in official docs before applying"


def report_fragment(report: Report) -> Markup | None:
    """The report body from ``pqcheckup.report.render_html(..., standalone=False)``, worded for
    the website (``audience="web"``: form options instead of CLI flags).

    This is the only HTML the templates mark safe: the renderer escapes every dynamic value and
    emits no scripts, inline styles or external resources (IMPLEMENTATION_PLAN §7.6).
    """
    from pqcheckup import report as report_mod

    try:
        html = report_mod.render_html(report, standalone=False, audience="web")
    except Exception:
        log.exception("report fragment rendering failed for result %s", log_ref(report.scan_id))
        return None
    return Markup(html)  # noqa: S704 - trusted renderer output, see docstring


def _days_text(days: int, date_text: str, iso: str) -> str:
    # Same wording as the report itself (single source of truth in report.copy).
    return deadline_when(iso, days, date_text)


_GRADE_REASON = re.compile(r"^(?:Base|Code) grade ([A-F])\b")
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def reason_check(text: str) -> dict[str, str]:
    """A reason line as a check row: ``status`` (pass/warn/fail/info), a ``word`` and the text.

    The status is read from the reason's own wording ("Base grade B: ...", "... at most C."),
    so colour is never the only signal: the word and an icon carry it too.
    """
    match = _GRADE_REASON.match(text)
    if match:
        grade = match.group(1)
        status, word = {"A": ("pass", "Pass"), "B": ("warn", "Gap")}.get(grade, ("fail", "Fail"))
    elif "at most" in text:
        status, word = "warn", "Limit"
    elif text.endswith("The grade is F."):
        status, word = "fail", "Fail"
    else:
        status, word = "info", "Note"
    return {"status": status, "word": word, "text": text}


def _top_severity(report: Report, remediation_id: str) -> str:
    found = {
        str(getattr(f.severity, "value", f.severity))
        for f in report.findings
        if f.remediation_ids and f.remediation_ids[0] == remediation_id
    }
    return next((s for s in _SEVERITY_ORDER if s in found), "medium")


_PLAIN_TITLES = {
    "A": "{host} is ready for quantum computers.",
    "B": "{host} is almost ready for quantum computers.",
    "C": "{host} is partly ready for quantum computers.",
    "D": "{host} is not ready for quantum computers yet.",
    "F": "{host} is not ready: its security settings are outdated or broken.",
    "?": "We could not get a clear answer from {host}.",
}


def plain_verdict(report: Report) -> dict[str, str]:
    """The result header for readers who are not engineers: one title and what it means."""
    grade = report.summary.overall_grade.value
    host = report.endpoints[0].host if report.endpoints else "This site"
    statuses = [ep.tls.kex_status for ep in report.endpoints if ep.tls]
    at_risk = any(s in TCP_NOT_PQ for s in statuses)
    if grade == "?":
        means = (
            "That does not mean it is not ready. Some networks block unusual test connections. "
            "Please try again later."
        )
    elif at_risk:
        means = (
            f"Someone who records traffic to {host} today could decrypt it once a large quantum "
            "computer exists. The fix is usually a settings change or a software update. "
            "Send the steps below to your developer or hosting provider."
        )
    elif grade == "A":
        means = (
            "Modern browsers already get post-quantum encryption here, so traffic recorded today "
            "stays protected. Nothing to do right now."
        )
    elif KexStatus.PQ_DEFAULT in statuses:
        means = (
            "Modern browsers already get post-quantum encryption here. Something else lowers the "
            "grade; the reasons are below."
        )
    else:
        means = "The reasons for this grade are below, with what to change."
    return {
        "title": _PLAIN_TITLES.get(grade, _PLAIN_TITLES["?"]).format(host=host),
        "means": means,
        "meaning": PLAIN_GRADE_MEANINGS.get(grade, ""),
    }


def result_view(report: Report) -> dict[str, Any]:
    """Everything the result templates show above the full report fragment."""
    summary = report.summary
    remediations = {r.id: r for r in report.remediations}
    top_fix = None
    for action in summary.top_actions[:1]:
        rem = remediations.get(action.remediation_id)
        top_fix = {
            "id": action.remediation_id,
            "title": rem.title if rem else action.title,
            "effort": EFFORT_LABELS.get(rem.effort, rem.effort) if rem else "",
            "verification": verification_label(rem.verification, rem.reviewed) if rem else "",
            "verified": bool(rem and rem.verification == "V"),
            "count": action.finding_count,
            "severity": _top_severity(report, action.remediation_id),
        }
    reasons: list[str] = []
    for grade_result in summary.domain_grades.values():
        reasons.extend(grade_result.reasons)
    if summary.code_grade is not None:
        reasons.extend(summary.code_grade.reasons)
    rules = {f.rule_id for f in report.findings}
    if "TLS-H3-PQ-ONLY" in rules:
        # Measured: browsers on HTTP/3 (always TLS 1.3) get PQ although TCP does not.
        reasons = [
            *reasons[:3],
            "Browsers using HTTP/3 already get post-quantum key exchange; the regular connection "
            "does not.",
        ]
    elif "TLS-H3-ADVERTISED" in rules:
        # Browsers on HTTP/3 (always TLS 1.3) may see PQ even when the TCP connection does not.
        reasons = [*reasons[:3], "HTTP/3 is offered, so some browsers may see different results."]
    deadlines = [
        {
            "title": d.title,
            "when": _days_text(d.days_remaining, d.date_text, d.date),
            "date": format_date(d.date),
            "iso": d.date[:10],
            "days": d.days_remaining,
            "issued": d.days_remaining < 0 and d.date_text.lower().startswith("issued"),
            "reported": d.label == "reported",
            "upcoming": d.days_remaining >= 0,
        }
        for d in report.deadlines
    ]
    upcoming = [d for d in deadlines if d["upcoming"]]
    in_force = [d for d in deadlines if not d["upcoming"]]
    return {
        "grade": summary.overall_grade.value,
        "headline": summary.headline,
        "meaning": GRADE_MEANINGS.get(summary.overall_grade.value, ""),
        "plain": plain_verdict(report),
        "reasons": reasons[:4],
        "checks": [reason_check(r) for r in reasons[:4]],
        "top_fix": top_fix,
        # Nearest upcoming dates first; rules already in force only fill the remaining slots.
        "deadlines": (upcoming + in_force)[:3],
        "deadline_cta": (upcoming or deadlines or [None])[0],
        "frameworks": situation_labels(report.options.frameworks),
        # When the handshakes ran, not when this report was (re)built.
        "scanned_at": format_ts(scanned_at(report)),
    }


def download_response(report: Report, fmt: str, text: str) -> Response:
    """An attachment; downloaded HTML is additionally sandboxed by CSP."""
    headers = {
        "content-disposition": f'attachment; filename="{OUTPUT_FILENAMES[fmt]}"',
        "cache-control": "no-store",
        "x-robots-tag": ROBOTS_NOINDEX,
    }
    if fmt == "html":
        headers["content-security-policy"] = DOWNLOAD_HTML_CSP
    return Response(text, media_type=_MEDIA_TYPES[fmt], headers=headers)
