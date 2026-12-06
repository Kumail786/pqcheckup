"""Report assembly (IMPLEMENTATION_PLAN.md §4, §7). Owner: workstream C.

``build_report`` turns scanner output into a :class:`Report`: endpoint findings plus code
findings, risk scores and the Mosca flag, sorting, grades, top actions, deadlines that apply,
remediation cards, the summary and the methodology block. Inputs are never mutated.
"""

from __future__ import annotations

import dataclasses
import secrets
from collections.abc import Iterable, Sequence
from datetime import UTC, date, datetime

from pqcheckup import constants
from pqcheckup.knowledge import Knowledge, load_knowledge
from pqcheckup.models import (
    Category,
    CodeScanResult,
    Context,
    DeadlineView,
    EndpointResult,
    Finding,
    Grade,
    KexStatus,
    RemediationView,
    Report,
    ScanOptions,
    Summary,
    ToolInfo,
    utc_timestamp,
)
from pqcheckup.report import copy
from pqcheckup.risk.endpoint_findings import findings_for_endpoint
from pqcheckup.risk.grading import grade_code, grade_endpoint, overall_grade
from pqcheckup.risk.remediation_select import select
from pqcheckup.risk.scoring import (
    score_findings,
    sort_findings,
    top_actions,
    years_until_horizon,
)

__all__ = ["DEADLINE_CONTEXTS", "build_report", "deadline_categories", "sanitize_options"]

DEADLINE_CONTEXTS = frozenset({Context.ENDPOINT, Context.PROD, Context.CONFIG, Context.MANIFEST})
_TLS_VERSION_RULES = frozenset({"TLS-NO-TLS13", "TLS-LEGACY-VERSION"})
_LEGACY_PROTOCOLS = frozenset({"SSLv3", "TLS1.0", "TLS1.1"})
_CATEGORY_DEADLINES: dict[str, frozenset[str]] = {
    Category.QV_KEX: frozenset({"kex"}),
    Category.QV_SIG: frozenset({"sig"}),
    Category.QV_UNK: frozenset({"kex", "sig"}),
}


def sanitize_options(options: ScanOptions) -> ScanOptions:
    """Drop local-only settings (CA file path, custom user agent) before they reach a report."""
    return dataclasses.replace(options, ca_file=None, user_agent=constants.DEFAULT_USER_AGENT)


def deadline_categories(f: Finding) -> frozenset[str]:
    """Deadline categories a finding makes relevant (inventory is always relevant)."""
    if f.context not in DEADLINE_CONTEXTS or f.category == Category.PQ:
        return frozenset()
    cats = set(_CATEGORY_DEADLINES.get(f.category, frozenset()))
    if f.rule_id in _TLS_VERSION_RULES or (f.algorithm in _LEGACY_PROTOCOLS):
        cats.add("tls_version")
    return frozenset(cats)


def _prepare_code_finding(f: Finding, kb: Knowledge, options: ScanOptions) -> Finding:
    rems = [r for r in f.remediation_ids if r in kb.remediations]
    if not rems and f.category != Category.PQ:
        rems = select(f.rule_id, [], kb)
    return dataclasses.replace(
        f,
        evidence=dict(f.evidence),
        snippet=f.snippet if options.include_snippets else None,
        remediation_ids=rems,
        deadline_ids=[],
        tags=list(f.tags),
        risk_score=0,
        urgent=False,
    )


def _deadlines(
    findings: Sequence[Finding], options: ScanOptions, today: date, kb: Knowledge
) -> list[DeadlineView]:
    frameworks = set(options.frameworks)
    per_finding = {f.id: deadline_categories(f) for f in findings}
    present = {"inventory"}.union(*per_finding.values())
    views: list[DeadlineView] = []
    for d in kb.deadlines:
        if "all" not in frameworks and d.framework not in frameworks:
            continue
        if not present & set(d.categories):
            continue
        specific = set(d.categories) - {"inventory"}
        linked = [f for f in findings if per_finding[f.id] & specific]
        for f in linked:
            if d.id not in f.deadline_ids:
                f.deadline_ids.append(d.id)
        views.append(
            DeadlineView(
                id=d.id,
                framework=d.framework,
                jurisdiction=d.jurisdiction,
                title=d.title,
                date=d.date.isoformat(),
                date_text=d.date_text,
                days_remaining=(d.date - today).days,
                requirement=d.requirement,
                applies_to=d.applies_to,
                verification=d.verification,
                label=d.label,
                sources=[dict(s) for s in d.sources],
                finding_ids=[f.id for f in linked],
            )
        )
    return views


def _host_of(f: Finding) -> str | None:
    if f.context != Context.ENDPOINT:
        return None
    return f.target.rsplit(":", 1)[0]


def _remediations(findings: Sequence[Finding], kb: Knowledge) -> list[RemediationView]:
    order: list[str] = []
    for f in findings:  # already sorted by risk: cards follow the same order
        for rid in f.remediation_ids:
            if rid in kb.remediations and rid not in order:
                order.append(rid)
    views: list[RemediationView] = []
    for rid in order:
        rem = kb.remediations[rid]
        linked = [f for f in findings if rid in f.remediation_ids]
        hosts = {h for h in (_host_of(f) for f in linked) if h}
        host = hosts.pop() if len(hosts) == 1 else "<host>"
        views.append(
            RemediationView(
                id=rem.id,
                title=rem.title,
                platforms=list(rem.platforms),
                verification=rem.verification,
                effort=rem.effort,
                steps=list(rem.steps),
                config=rem.config,
                config_lang=rem.config_lang,
                config_verification=rem.config_verification,
                verify=[v.replace("{host}", host) for v in rem.verify],
                pitfalls=list(rem.pitfalls),
                sources=[dict(s) for s in rem.sources],
                finding_ids=[f.id for f in linked],
                reviewed=rem.reviewed.isoformat(),
            )
        )
    return views


def _counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in reversed(constants.SEVERITY_ORDER)}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def build_report(
    endpoints: Sequence[EndpointResult],
    code: CodeScanResult | None,
    options: ScanOptions,
    *,
    scan_id: str | None = None,
    now: datetime | None = None,
) -> Report:
    """Endpoint findings + code findings → scores, grades, deadlines, remediations, summary."""
    kb = load_knowledge()
    now = datetime.now(UTC) if now is None else now
    today = now.astimezone(UTC).date()
    scan_id = scan_id or secrets.token_urlsafe(16)
    endpoints = list(endpoints)

    findings: list[Finding] = []
    for ep in endpoints:
        findings.extend(findings_for_endpoint(ep, kb))
    code_out: CodeScanResult | None = None
    if code is not None:
        code_findings = [_prepare_code_finding(f, kb, options) for f in code.findings]
        findings.extend(code_findings)
        code_out = dataclasses.replace(code, findings=code_findings)

    score_findings(findings, options.shelf_life_years, options.horizon_year, today, kb)
    findings = sort_findings(findings)
    if code_out is not None:
        code_out.findings = sort_findings(code_out.findings)

    deadlines = _deadlines(findings, options, today, kb)
    remediations = _remediations(findings, kb)

    domain_grades = {f"{ep.host}:{ep.port}": grade_endpoint(ep, findings) for ep in endpoints}
    code_grade = grade_code(code_out.findings) if code_out is not None else None
    grades: list[Grade] = [g.grade for g in domain_grades.values()]
    if code_grade is not None:
        grades.append(code_grade.grade)
    overall = overall_grade(grades)

    pq_default = sum(1 for ep in endpoints if ep.tls and ep.tls.kex_status == KexStatus.PQ_DEFAULT)
    graded = sum(1 for g in domain_grades.values() if g.grade != Grade.NOT_GRADED)
    summary = Summary(
        overall_grade=overall,
        headline=copy.headline(
            overall.value,
            pq_default,
            graded,
            len(domain_grades),
            code_grade.grade.value if code_grade else None,
        ),
        top_actions=top_actions(findings, kb),
        domain_grades=domain_grades,
        code_grade=code_grade,
        counts=_counts(findings),
    )
    methodology: dict[str, object] = {
        "probes": list(copy.PROBES),
        "rubric_version": constants.RUBRIC_VERSION,
        "limitations": list(copy.LIMITATIONS),
        "knowledge_reviewed": kb.reviewed,
        "mosca": {
            "shelf_life_years": options.shelf_life_years,
            "horizon_year": options.horizon_year,
            "years_until_horizon": round(years_until_horizon(options.horizon_year, today), 2),
        },
    }
    return Report(
        report_schema_version=constants.REPORT_SCHEMA_VERSION,
        tool=ToolInfo("pqcheckup", constants.VERSION, kb.reviewed),
        scan_id=scan_id,
        generated_at=utc_timestamp(now),
        options=sanitize_options(options),
        summary=summary,
        endpoints=endpoints,
        code=code_out,
        findings=findings,
        deadlines=deadlines,
        remediations=remediations,
        methodology=methodology,
    )
