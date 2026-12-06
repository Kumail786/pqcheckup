"""Markdown summary for ``$GITHUB_STEP_SUMMARY`` (IMPLEMENTATION_PLAN.md §7.9). Owner: C.

At most 80 lines: grade table per target, top 5 findings, top 3 actions with their
verification label, next 3 deadlines and the output file list.
"""

from __future__ import annotations

from collections.abc import Sequence

from pqcheckup.models import Category, Report
from pqcheckup.report import copy

__all__ = ["MAX_LINES", "md_escape", "render_markdown"]

MAX_LINES = 80


def md_escape(text: object) -> str:
    """Safe inside a table cell or list item: no pipes, newlines or raw HTML."""
    s = " ".join(str(text).split())
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
        .replace("`", "'")
    )


def render_markdown(report: Report, files: Sequence[str] | None = None) -> str:
    s = report.summary
    lines = [
        "# Post-Quantum Checkup: post-quantum readiness",
        "",
        f"**{md_escape(s.headline)}**",
        "",
        "| Target | Grade | Verdict |",
        "|---|---|---|",
    ]
    for ep in report.endpoints[:20]:
        key = f"{ep.host}:{ep.port}"
        gr = s.domain_grades.get(key)
        grade = gr.grade.value if gr else "?"
        verdict = copy.target_verdict(ep, grade, gr.caps if gr else [])
        lines.append(f"| {md_escape(key)} | **{grade}** | {md_escape(verdict)} |")
    if len(report.endpoints) > 20:
        lines.append(f"| and {len(report.endpoints) - 20} more | | See the full report. |")
    if report.code is not None and s.code_grade is not None:
        reason = s.code_grade.reasons[0] if s.code_grade.reasons else ""
        lines.append(
            f"| Code: {md_escape(report.code.root_label)} | **{s.code_grade.grade.value}** "
            f"| {md_escape(reason)} |"
        )

    top = [f for f in report.findings if f.category != Category.PQ][:5]
    if top:
        lines += ["", "## Top findings", ""]
        for i, f in enumerate(top, 1):
            where = f.target
            if f.location is not None:
                where = (
                    f"{f.location.path}:{f.location.line}" if f.location.line else f.location.path
                )
            urgent = " (urgent)" if f.urgent else ""
            lines.append(
                f"{i}. **{f.severity.value.capitalize()}** {md_escape(where)}: "
                f"{md_escape(f.title)}{urgent}"
            )

    rems = {r.id: r for r in report.remediations}
    actions = [(ta, rems[ta.remediation_id]) for ta in s.top_actions if ta.remediation_id in rems]
    if actions:
        lines += ["", "## Top actions", ""]
        for i, (ta, rem) in enumerate(actions[:3], 1):
            label = copy.verification_label(rem.verification, rem.reviewed)
            lines.append(
                f"{i}. **{md_escape(ta.title)}** ({copy.effort_label(rem.effort)}). "
                f"_{md_escape(label)}._"
            )

    upcoming = [d for d in report.deadlines if d.days_remaining >= 0][:3]
    if upcoming:
        lines += ["", "## Next deadlines", ""]
        for d in upcoming:
            reported = f" {copy.REPORTED_LABEL}" if d.label else ""
            when = copy.deadline_when(d.date, d.days_remaining)
            lines.append(f"- {md_escape(when)}: {md_escape(d.title)}{reported}")

    if files:
        lines += ["", "## Files", ""]
        lines += [f"- `{md_escape(name)}`" for name in files]

    lines += [
        "",
        f"_Post-Quantum Checkup {report.tool.version}. Rubric v1. This is not a certification._",
    ]
    return "\n".join(lines[:MAX_LINES]) + "\n"
