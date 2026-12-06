"""Risk scores, Mosca urgency, sorting and top actions (§7.3)."""

from __future__ import annotations

import dataclasses
from datetime import date

import pytest

from pqcheckup.knowledge import load_knowledge
from pqcheckup.models import (
    Category,
    Confidence,
    Context,
    Finding,
    Location,
    ScanOptions,
    Severity,
)
from pqcheckup.risk.scoring import (
    mosca_urgent,
    risk_score,
    score_findings,
    sort_findings,
    top_actions,
    years_until_horizon,
)
from tests.risk.factories import combined_report, endpoint, report_for

KB = load_knowledge()
TODAY = date(2026, 12, 6)


def finding(
    rule: str = "TLS-KEX-CLASSICAL",
    *,
    category: Category = Category.QV_KEX,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    context: Context = Context.ENDPOINT,
    remediation_ids: list[str] | None = None,
    tags: list[str] | None = None,
    path: str | None = None,
    line: int | None = None,
) -> Finding:
    return Finding(
        id=f"{rule}-{path}-{line}",
        rule_id=rule,
        title=rule,
        category=category,
        severity=severity,
        confidence=confidence,
        context=context,
        target="t",
        location=Location(path, line) if path else None,
        message="m",
        remediation_ids=list(remediation_ids or []),
        tags=list(tags or []),
    )


def test_years_until_horizon() -> None:
    assert years_until_horizon(2030, TODAY) == pytest.approx(1486 / 365.25)
    assert years_until_horizon(2035, TODAY) > 9


def test_mosca_examples() -> None:
    config = finding(remediation_ids=["nginx.hybrid"])  # effort config = 0.25 years
    assert not mosca_urgent(config, 3, 2030, TODAY, KB)  # 3.25 < 4.07
    assert mosca_urgent(config, 5, 2030, TODAY, KB)  # 5.25 > 4.07
    assert not mosca_urgent(config, None, 2030, TODAY, KB)
    assert not mosca_urgent(config, 5, 2035, TODAY, KB)
    upgrade = finding(remediation_ids=[])  # default effort "upgrade" = 1 year
    assert not mosca_urgent(upgrade, 3, 2030, TODAY, KB)  # 4.0 < 4.07
    assert mosca_urgent(upgrade, 3.1, 2030, TODAY, KB)
    replace = finding(remediation_ids=["code.kex_to_mlkem"])  # 2 years
    assert mosca_urgent(replace, 2.1, 2030, TODAY, KB)
    sig = finding(category=Category.QV_SIG, remediation_ids=["nginx.hybrid"])
    assert not mosca_urgent(sig, 50, 2030, TODAY, KB)


def test_risk_score_formula() -> None:
    assert risk_score(finding(), False) == 75
    assert risk_score(finding(), True) == 90
    assert risk_score(finding(severity=Severity.CRITICAL, category=Category.WEAK), True) == 100
    long_lived = finding(category=Category.QV_SIG, severity=Severity.LOW, tags=["long-lived"])
    assert risk_score(long_lived, False) == 21  # 25 * 0.85
    plain_sig = finding(category=Category.QV_SIG, severity=Severity.LOW)
    assert risk_score(plain_sig, False) == 15  # 25 * 0.6
    manifest = finding(
        category=Category.QV_UNK,
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        context=Context.MANIFEST,
    )
    assert risk_score(manifest, False) == 11  # 25 * 0.7 * 0.8 * 0.8 = 11.2
    assert risk_score(finding(category=Category.PQ, severity=Severity.INFO), True) == 15
    assert risk_score(finding(category=Category.PQ, severity=Severity.INFO), False) == 0
    docs = finding(category=Category.WEAK, context=Context.DOCS)
    assert risk_score(docs, False) == 15  # 75 * 0.2


def test_score_findings_sets_urgent_and_score() -> None:
    fs = [finding(remediation_ids=["nginx.hybrid"]), finding(category=Category.WEAK)]
    score_findings(fs, 5, 2030, TODAY, KB)
    assert [f.urgent for f in fs] == [True, False]
    assert [f.risk_score for f in fs] == [90, 75]


def test_urgent_flag_reorders_but_never_changes_grades() -> None:
    eps = [endpoint("endpoint_classical_ssh_pq"), endpoint("endpoint_pq_default_legacy")]
    plain = report_for(eps)
    urgent = report_for(eps, options=ScanOptions(shelf_life_years=10))
    assert {k: g.grade for k, g in plain.summary.domain_grades.items()} == {
        k: g.grade for k, g in urgent.summary.domain_grades.items()
    }
    kex = next(f for f in urgent.findings if f.rule_id == "TLS-KEX-CLASSICAL")
    assert kex.urgent and kex.risk_score == 90
    assert urgent.findings[0].rule_id == "TLS-KEX-CLASSICAL"


def test_sort_order() -> None:
    a = finding("B-RULE", severity=Severity.HIGH, path="b.py", line=2)
    b = finding("A-RULE", severity=Severity.HIGH, path="z.py", line=1)
    c = finding("A-RULE", severity=Severity.HIGH, path="a.py", line=9)
    d = finding("C-RULE", category=Category.WEAK, severity=Severity.CRITICAL)
    for f in (a, b, c, d):
        f.risk_score = risk_score(f, False)
    a.risk_score = b.risk_score = c.risk_score = 75
    assert [f.id for f in sort_findings([a, b, c, d])] == [d.id, c.id, b.id, a.id]


def test_report_findings_are_sorted() -> None:
    report = combined_report()
    keys = [(-f.risk_score, f.rule_id) for f in report.findings]
    assert [k[0] for k in keys] == sorted(k[0] for k in keys)


def test_top_actions() -> None:
    report = combined_report()
    actions = report.summary.top_actions
    assert 1 <= len(actions) <= 3
    assert [a.max_risk for a in actions] == sorted((a.max_risk for a in actions), reverse=True)
    rem_ids = {a.remediation_id for a in actions}
    assert "cert.no_public_pq_yet" not in rem_ids
    for a in actions:
        members = [f for f in report.findings if f.remediation_ids[:1] == [a.remediation_id]]
        members = [f for f in members if f.severity != Severity.INFO]
        assert a.finding_count == len(members)
        assert a.title == KB.remediations[a.remediation_id].title


def test_top_actions_group_by_first_remediation() -> None:
    fs = [
        finding(remediation_ids=["nginx.hybrid", "openssl.upgrade_35"]),
        finding(remediation_ids=["nginx.hybrid"], severity=Severity.MEDIUM),
        finding(remediation_ids=["tls.disable_legacy_versions"], category=Category.WEAK),
        finding(remediation_ids=["cert.no_public_pq_yet"], category=Category.QV_SIG),
        finding(remediation_ids=["provider.ask_pq"], severity=Severity.INFO),
    ]
    score_findings(fs, None, 2030, TODAY, KB)
    actions = top_actions(sort_findings(fs), KB)
    # both groups peak at 75; ties follow knowledge-base order
    assert [(a.remediation_id, a.finding_count, a.max_risk) for a in actions] == [
        ("tls.disable_legacy_versions", 1, 75),
        ("nginx.hybrid", 2, 75),
    ]


def test_days_remaining_for_sama_inventory() -> None:
    report = report_for([endpoint("endpoint_pq_default_legacy")])
    sama = next(d for d in report.deadlines if d.id == "sama-inventory")
    assert sama.days_remaining == 25
    assert sama.label == "reported"
    pci = next(d for d in report.deadlines if d.id == "pci-12-3-3")
    assert pci.days_remaining < 0  # in force


def test_deadline_filters() -> None:
    eps = [endpoint("endpoint_pq_default_sucuri")]
    only_sama = report_for(eps, options=ScanOptions(frameworks=("sama",)))
    assert {d.framework for d in only_sama.deadlines} == {"sama"}
    # pq_default with a classical certificate: signature deadlines apply, key exchange ones do not
    ids = {d.id for d in report_for(eps).deadlines}
    assert "us-eo14412-sig" in ids and "us-eo14412-kex" not in ids
    assert "us-tls13" not in ids  # TLS 1.3 works and no legacy versions
    legacy = report_for([endpoint("endpoint_pq_default_legacy")])
    tls13 = next(d for d in legacy.deadlines if d.id == "us-tls13")
    linked = {f.rule_id for f in legacy.findings if f.id in tls13.finding_ids}
    assert linked == {"TLS-LEGACY-VERSION"}
    legacy_finding = next(f for f in legacy.findings if f.rule_id == "TLS-LEGACY-VERSION")
    assert "us-tls13" in legacy_finding.deadline_ids


def test_engine_does_not_mutate_code_input() -> None:
    from tests.risk.factories import code_result

    code = code_result()
    before = dataclasses.asdict(code)
    report_for([], code, ScanOptions(include_snippets=False))
    assert dataclasses.asdict(code) == before
