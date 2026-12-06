"""View models shared by the endpoint and code result pages."""

from __future__ import annotations

import logging
from datetime import UTC, date, datetime
from typing import Any

from markupsafe import Markup
from starlette.responses import Response

from pqcheckup.constants import OUTPUT_FILENAMES
from pqcheckup.models import Report
from pqcheckup.report.copy import deadline_when
from pqcheckup.web.content import situation_labels
from pqcheckup.web.security import DOWNLOAD_HTML_CSP

__all__ = [
    "download_response",
    "format_date",
    "format_ts",
    "report_fragment",
    "result_view",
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
    """The report body from ``pqcheckup.report.render_html(..., standalone=False)``.

    This is the only HTML the templates mark safe: the renderer escapes every dynamic value and
    emits no scripts, inline styles or external resources (IMPLEMENTATION_PLAN §7.6).
    """
    from pqcheckup import report as report_mod

    try:
        html = report_mod.render_html(report, standalone=False)
    except Exception:
        log.exception("report fragment rendering failed for scan %s", report.scan_id)
        return None
    return Markup(html)  # noqa: S704 - trusted renderer output, see docstring


def _days_text(days: int, date_text: str, iso: str) -> str:
    # Same wording as the report itself (single source of truth in report.copy).
    return deadline_when(iso, days, date_text)


def result_view(report: Report) -> dict[str, Any]:
    """Everything the result templates show above the full report fragment."""
    summary = report.summary
    remediations = {r.id: r for r in report.remediations}
    top_fix = None
    for action in summary.top_actions[:1]:
        rem = remediations.get(action.remediation_id)
        top_fix = {
            "title": rem.title if rem else action.title,
            "effort": EFFORT_LABELS.get(rem.effort, rem.effort) if rem else "",
            "verification": verification_label(rem.verification, rem.reviewed) if rem else "",
            "count": action.finding_count,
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
        "reasons": reasons[:4],
        "top_fix": top_fix,
        # Nearest upcoming dates first; rules already in force only fill the remaining slots.
        "deadlines": (upcoming + in_force)[:3],
        "deadline_cta": (upcoming or deadlines or [None])[0],
        "frameworks": situation_labels(report.options.frameworks),
        "scanned_at": format_ts(report.generated_at),
    }


def download_response(report: Report, fmt: str, text: str) -> Response:
    """An attachment; downloaded HTML is additionally sandboxed by CSP."""
    headers = {
        "content-disposition": f'attachment; filename="{OUTPUT_FILENAMES[fmt]}"',
        "cache-control": "no-store",
        "x-robots-tag": "noindex",
    }
    if fmt == "html":
        headers["content-security-policy"] = DOWNLOAD_HTML_CSP
    return Response(text, media_type=_MEDIA_TYPES[fmt], headers=headers)
