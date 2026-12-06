"""Risk scoring and the Mosca urgency flag (IMPLEMENTATION_PLAN.md §7.3). Owner: workstream C.

    risk_score = min(100, round(SEV * CAT * CONF * CTX) + (15 if urgent else 0))
    urgent     = shelf is not None and category == QV-KEX and
                 shelf + EFFORT_YEARS[effort of remediation_ids[0]] > years until 31 Dec horizon

The urgent flag re-orders priorities only; it never changes a grade (PLAN §6.3).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import date

from pqcheckup.constants import SEVERITY_ORDER
from pqcheckup.knowledge import Knowledge
from pqcheckup.models import Category, Confidence, Context, Finding, Severity, TopAction

__all__ = [
    "CAT",
    "CONF",
    "CTX",
    "EFFORT_YEARS",
    "SEV",
    "URGENT_BONUS",
    "base_score",
    "effort_of",
    "mosca_urgent",
    "risk_score",
    "score_findings",
    "sort_findings",
    "top_actions",
    "years_until_horizon",
]

SEV: Mapping[str, int] = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 75,
    Severity.MEDIUM: 50,
    Severity.LOW: 25,
    Severity.INFO: 5,
}
CAT: Mapping[str, float] = {
    Category.QV_KEX: 1.0,
    Category.WEAK: 1.0,
    Category.SECRET: 1.0,
    Category.HYGIENE: 0.9,
    Category.QV_UNK: 0.7,
    Category.QV_SIG: 0.6,
    Category.SYM: 0.3,
    Category.PQ: 0.0,
}
QV_SIG_LONG_LIVED = 0.85
CONF: Mapping[str, float] = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.8, Confidence.LOW: 0.5}
CTX: Mapping[str, float] = {
    Context.ENDPOINT: 1.0,
    Context.PROD: 1.0,
    Context.CONFIG: 1.0,
    Context.MANIFEST: 0.8,
    Context.VENDORED: 0.5,
    Context.GENERATED: 0.5,
    Context.MINIFIED: 0.5,
    Context.TEST: 0.4,
    Context.EXAMPLE: 0.4,
    Context.DOCS: 0.2,
}
EFFORT_YEARS: Mapping[str, float] = {
    "config": 0.25,
    "provider": 0.25,
    "upgrade": 1.0,
    "replace": 2.0,
}
DEFAULT_EFFORT = "upgrade"
URGENT_BONUS = 15
TOP_ACTIONS = 3
NO_ACTION_REMEDIATIONS = frozenset({"cert.no_public_pq_yet"})


def years_until_horizon(horizon_year: int, today: date) -> float:
    return (date(horizon_year, 12, 31) - today).days / 365.25


def effort_of(f: Finding, kb: Knowledge) -> str:
    if f.remediation_ids and f.remediation_ids[0] in kb.remediations:
        return kb.remediations[f.remediation_ids[0]].effort
    return DEFAULT_EFFORT


def mosca_urgent(f: Finding, shelf: float | None, horizon: int, today: date, kb: Knowledge) -> bool:
    """Mosca: data shelf life + migration time exceeds the time left before the horizon."""
    if shelf is None or f.category != Category.QV_KEX:
        return False
    return shelf + EFFORT_YEARS[effort_of(f, kb)] > years_until_horizon(horizon, today)


def base_score(f: Finding) -> float:
    cat = CAT[f.category]
    if f.category == Category.QV_SIG and "long-lived" in f.tags:
        cat = QV_SIG_LONG_LIVED
    return SEV[f.severity] * cat * CONF[f.confidence] * CTX[f.context]


def risk_score(f: Finding, urgent: bool) -> int:
    return min(100, round(base_score(f)) + (URGENT_BONUS if urgent else 0))


def score_findings(
    findings: Iterable[Finding], shelf: float | None, horizon: int, today: date, kb: Knowledge
) -> None:
    """Set ``urgent`` and ``risk_score`` in place."""
    for f in findings:
        f.urgent = mosca_urgent(f, shelf, horizon, today, kb)
        f.risk_score = risk_score(f, f.urgent)


def _sort_key(f: Finding) -> tuple[int, int, str, str, int]:
    path = f.location.path if f.location else ""
    line = f.location.line if f.location and f.location.line is not None else 0
    return (-f.risk_score, -SEVERITY_ORDER.index(f.severity), f.rule_id, path, line)


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Sort by ``(-risk_score, -severity_rank, rule_id, path, line)``; ties keep target order."""
    return sorted(findings, key=lambda f: (*_sort_key(f), f.target))


def top_actions(findings: Sequence[Finding], kb: Knowledge) -> list[TopAction]:
    """Group findings by first remediation id, rank groups by highest risk, keep 3.

    Info-level and post-quantum findings are left out, and so are "nothing to change today"
    entries: none of them need action first.
    """
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        if f.category == Category.PQ or f.severity == Severity.INFO or not f.remediation_ids:
            continue
        if f.remediation_ids[0] in NO_ACTION_REMEDIATIONS:
            continue
        groups.setdefault(f.remediation_ids[0], []).append(f)
    order = {rid: i for i, rid in enumerate(kb.remediations)}
    ranked = sorted(
        groups.items(),
        key=lambda kv: (-max(f.risk_score for f in kv[1]), order.get(kv[0], 999), kv[0]),
    )
    out: list[TopAction] = []
    for rid, members in ranked[:TOP_ACTIONS]:
        title = kb.remediations[rid].title if rid in kb.remediations else rid
        out.append(TopAction(rid, title, len(members), max(f.risk_score for f in members)))
    return out
