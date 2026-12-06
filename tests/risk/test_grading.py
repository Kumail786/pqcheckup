"""Grading (PLAN §6, IMPLEMENTATION_PLAN §7.4): every rubric row, every cap, every golden."""

from __future__ import annotations

import dataclasses

import pytest

from pqcheckup.models import (
    Category,
    Confidence,
    Context,
    EndpointResult,
    Finding,
    Grade,
    KexStatus,
    Location,
    Severity,
)
from pqcheckup.risk.grading import (
    BASE,
    CAPS,
    RUBRIC_BASE,
    RUBRIC_CAPS,
    RUBRIC_CODE,
    grade_code,
    grade_endpoint,
    overall_grade,
)
from tests.risk.factories import (
    code_result,
    endpoint,
    endpoint_stems,
    golden_report,
    report_for,
)


def _finding(rule: str, target: str) -> Finding:
    return Finding(
        id=rule,
        rule_id=rule,
        title=rule,
        category=Category.HYGIENE,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        context=Context.ENDPOINT,
        target=target,
        message="m",
    )


def _code(
    severity: Severity,
    confidence: Confidence = Confidence.HIGH,
    *,
    category: Category = Category.QV_KEX,
    context: Context = Context.PROD,
) -> Finding:
    return Finding(
        id=f"{severity}{confidence}{category}{context}",
        rule_id="X-RULE",
        title="x",
        category=category,
        severity=severity,
        confidence=confidence,
        context=context,
        target="repo",
        location=Location("app.py", 1),
        message="m",
    )


# --------------------------------------------------------------------------- rubric tables
def test_rubric_tables_are_lists_of_dicts() -> None:
    for table in (RUBRIC_BASE, RUBRIC_CAPS, RUBRIC_CODE):
        assert isinstance(table, list) and table
        assert all(isinstance(row, dict) for row in table)
    assert [r["grade"] for r in RUBRIC_BASE] == ["A", "B", "C", "D", "F", "?"]
    assert [r["id"] for r in RUBRIC_CAPS] == [
        "CAP-LEGACY-TLS",
        "CAP-LARGE-HELLO",
        "CAP-CERT-INVALID",
        "CAP-SSH-NO-PQ",
        "CAP-SSH-WEAK",
        "CAP-CERT-BROKEN",
    ]
    assert [r["max_grade"] for r in RUBRIC_CAPS] == ["B", "C", "C", "C", "D", "F"]
    assert [r["grade"] for r in RUBRIC_CODE] == ["F", "D", "C", "B", "A"]
    assert BASE == {
        KexStatus.PQ_DEFAULT: Grade.A,
        KexStatus.PQ_SUPPORTED_NOT_PREFERRED: Grade.B,
        KexStatus.PQ_OBSOLETE_ONLY: Grade.C,
        KexStatus.CLASSICAL_ONLY: Grade.D,
        KexStatus.NO_TLS13: Grade.F,
    }


# --------------------------------------------------------------------------- goldens
@pytest.mark.parametrize("stem", endpoint_stems())
def test_golden_endpoint_grades(stem: str, golden_expected: dict) -> None:
    expected = golden_expected[stem]
    report = golden_report(stem)
    (result,) = report.summary.domain_grades.values()
    assert result.grade.value == expected["grade"]
    assert (result.base.value if result.base else "") == expected["base"]
    assert [c.id for c in result.caps] == expected["caps"]
    assert result.reasons
    assert report.summary.overall_grade.value == expected["grade"]


def test_golden_code_grade(golden_expected: dict) -> None:
    report = golden_report("code_result_mixed")
    assert report.summary.code_grade is not None
    assert (
        report.summary.code_grade.grade.value == golden_expected["code_result_mixed"]["code_grade"]
    )
    assert report.summary.overall_grade.value == "F"


def test_apache_golden_remediation_order(golden_expected: dict) -> None:
    report = golden_report("endpoint_apache_openssl30")
    kex = next(f for f in report.findings if f.rule_id == "TLS-KEX-CLASSICAL")
    expected = golden_expected["endpoint_apache_openssl30"]["remediation_TLS-KEX-CLASSICAL"]
    assert (
        kex.remediation_ids == expected == ["apache.hybrid", "openssl.upgrade_35", "distro.ubuntu"]
    )


# --------------------------------------------------------------------------- base rows
def _with_status(status: KexStatus) -> EndpointResult:
    ep = endpoint("endpoint_pq_default_sucuri")
    assert ep.tls is not None
    return dataclasses.replace(ep, tls=dataclasses.replace(ep.tls, kex_status=status))


@pytest.mark.parametrize(("status", "grade"), list(BASE.items()))
def test_every_base_row(status: KexStatus, grade: Grade) -> None:
    result = grade_endpoint(_with_status(status), [])
    assert result.base == grade and result.grade == grade and result.caps == []


@pytest.mark.parametrize("status", [KexStatus.INCONCLUSIVE, KexStatus.UNREACHABLE])
def test_not_graded_rows(status: KexStatus) -> None:
    result = grade_endpoint(_with_status(status), [])
    assert result.grade == Grade.NOT_GRADED and result.base is None
    assert result.reasons and result.reasons[0].startswith("Not graded")


def test_missing_tls_is_unreachable() -> None:
    ep = dataclasses.replace(endpoint("endpoint_pq_default_sucuri"), tls=None)
    assert grade_endpoint(ep, []).grade == Grade.NOT_GRADED


# --------------------------------------------------------------------------- caps
@pytest.mark.parametrize(("cap_id", "rules", "cap_grade"), CAPS)
def test_every_cap_and_trigger(cap_id: str, rules: frozenset[str], cap_grade: Grade) -> None:
    ep = endpoint("endpoint_pq_default_sucuri")  # base A
    target = f"{ep.host}:{ep.port}"
    for rule in sorted(rules):
        result = grade_endpoint(ep, [_finding(rule, target)])
        assert [c.id for c in result.caps] == [cap_id]
        assert result.grade == cap_grade
        assert result.base == Grade.A
        assert cap_id in result.caps[0].id and result.caps[0].reason


def test_caps_ignore_other_targets_and_never_raise_grade() -> None:
    ep = _with_status(KexStatus.NO_TLS13)  # base F
    target = f"{ep.host}:{ep.port}"
    assert grade_endpoint(ep, [_finding("TLS-LEGACY-VERSION", target)]).grade == Grade.F
    other = grade_endpoint(endpoint("endpoint_pq_default_sucuri"), [_finding("CERT-WEAK", "x:1")])
    assert other.grade == Grade.A


def test_worst_cap_wins() -> None:
    ep = endpoint("endpoint_pq_default_sucuri")
    target = f"{ep.host}:{ep.port}"
    found = [_finding(r, target) for r in ("TLS-LEGACY-VERSION", "SSH-KEX-WEAK")]
    result = grade_endpoint(ep, found)
    assert result.grade == Grade.D
    assert [c.id for c in result.caps] == ["CAP-LEGACY-TLS", "CAP-SSH-WEAK"]


def test_classical_certificate_does_not_lower_grade() -> None:
    report = golden_report("endpoint_pq_default_sucuri")
    assert any(f.rule_id == "CERT-QV-SIG" for f in report.findings)
    assert report.summary.overall_grade == Grade.A


# --------------------------------------------------------------------------- code rows
def test_code_rows() -> None:
    assert grade_code([_code(Severity.CRITICAL, Confidence.MEDIUM)]).grade == Grade.F
    assert grade_code([_code(Severity.CRITICAL, Confidence.LOW)]).grade == Grade.B
    assert grade_code([_code(Severity.HIGH)]).grade == Grade.D
    assert grade_code([_code(Severity.HIGH, Confidence.MEDIUM)]).grade == Grade.C
    assert grade_code([_code(Severity.MEDIUM)]).grade == Grade.C
    assert grade_code([_code(Severity.MEDIUM, Confidence.MEDIUM)]).grade == Grade.B
    assert grade_code([_code(Severity.LOW, Confidence.LOW)]).grade == Grade.B
    assert grade_code([]).grade == Grade.A
    a = grade_code([])
    assert "no quantum-vulnerable cryptography found" in a.reasons[0]


def test_code_grade_ignores_excluded_contexts_and_categories() -> None:
    for ctx in (Context.TEST, Context.EXAMPLE, Context.DOCS, Context.VENDORED, Context.GENERATED):
        result = grade_code([_code(Severity.CRITICAL, context=ctx)])
        assert result.grade == Grade.A
        assert len(result.reasons) == 2  # the "listed but not counted" note
    for cat in (Category.PQ, Category.SYM):
        assert grade_code([_code(Severity.CRITICAL, category=cat)]).grade == Grade.A
    assert grade_code([_code(Severity.INFO, category=Category.HYGIENE)]).grade == Grade.A
    for ctx in (Context.CONFIG, Context.MANIFEST):
        assert grade_code([_code(Severity.HIGH, context=ctx)]).grade == Grade.D


# --------------------------------------------------------------------------- overall
def test_overall_grade() -> None:
    assert overall_grade([Grade.A, Grade.C, Grade.B]) == Grade.C
    assert overall_grade([Grade.A, Grade.NOT_GRADED]) == Grade.A
    assert overall_grade([Grade.NOT_GRADED]) == Grade.NOT_GRADED
    assert overall_grade([]) == Grade.NOT_GRADED


def test_overall_includes_code_and_skips_not_graded() -> None:
    report = report_for(
        [endpoint("endpoint_pq_default_sucuri"), endpoint("endpoint_inconclusive")], code_result()
    )
    assert report.summary.overall_grade == Grade.F
    only_eps = report_for(
        [endpoint("endpoint_pq_default_sucuri"), endpoint("endpoint_inconclusive")]
    )
    assert only_eps.summary.overall_grade == Grade.A
