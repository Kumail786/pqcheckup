"""Copy rules (PLAN §7.2): short sentences, no banned words, labels and dates."""

from __future__ import annotations

import re
from collections.abc import Iterator

import pytest

from pqcheckup.knowledge import load_knowledge
from pqcheckup.models import Report
from pqcheckup.report import copy
from pqcheckup.risk.grading import RUBRIC_CAPS, RUBRIC_CODE
from tests.conftest import golden_stems
from tests.risk.factories import combined_report, golden_report

SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9`'\"(])")
BANNED = ("quantum-safe", "quantum safe", "compliant")
MAX_WORDS = 20


def sentences(text: str) -> list[str]:
    return [s for s in SPLIT.split(text.strip()) if s]


def _report_copy(report: Report) -> Iterator[str]:
    yield report.summary.headline
    yield from copy.short_version(report)
    for f in report.findings:
        if f.context.value == "endpoint":
            yield f.title
            yield f.message
    for g in report.summary.domain_grades.values():
        yield from g.reasons
    if report.summary.code_grade:
        yield from report.summary.code_grade.reasons
    for ep in report.endpoints:
        gr = report.summary.domain_grades[f"{ep.host}:{ep.port}"]
        yield copy.target_verdict(ep, gr.grade.value, gr.caps)


def _static_copy() -> Iterator[str]:
    yield from copy.BASE_REASONS.values()
    yield from copy.CAP_REASONS.values()
    yield from copy.WHY_IT_MATTERS.values()
    yield from copy.RULE_WHY.values()
    yield from copy.TITLES.values()
    yield from copy.GRADE_MEANINGS.values()
    yield from copy.LIMITATIONS
    yield from copy.PROBES
    yield copy.INVENTORY_NOTE
    for term, definition in copy.GLOSSARY:
        yield term
        yield definition
    for row in RUBRIC_CAPS:
        yield row["trigger"]
    for row in RUBRIC_CODE:
        yield row["condition"]
    kb = load_knowledge()
    for rem in kb.remediations.values():
        yield rem.title
        yield from rem.steps
        yield from rem.pitfalls
    for d in kb.deadlines:
        yield d.title
        yield d.requirement


def _check(text: str) -> None:
    lower = text.lower()
    for word in BANNED:
        assert word not in lower, text
    for s in sentences(text):
        assert len(s.split()) <= MAX_WORDS, s


@pytest.mark.parametrize("name", ["combined", *golden_stems()])
def test_report_copy(name: str) -> None:
    report = combined_report() if name == "combined" else golden_report(name)
    for text in _report_copy(report):
        _check(text)


def test_static_copy() -> None:
    for text in _static_copy():
        _check(text)


def test_short_version_is_three_to_five_sentences() -> None:
    for report in (combined_report(), golden_report("endpoint_apache_openssl30")):
        lines = copy.short_version(report)
        assert 3 <= len(lines) <= 5


def test_canonical_phrases() -> None:
    assert copy.pq_default_message("a.example") == (
        "Modern browsers connecting to a.example already use post-quantum key exchange "
        "(X25519MLKEM768). Traffic recorded today stays protected against "
        "harvest-now-decrypt-later."
    )
    assert copy.classical_only_message("a.example", "x25519").startswith(
        "a.example agrees encryption keys with x25519 only."
    )
    assert "2 Jan 2030" in copy.no_tls13_message("a.example")
    cert = copy.certificate_message("RSA-2048")
    assert "Nothing to change today; make sure renewal is automated." in cert


def test_dates_and_labels() -> None:
    assert copy.fmt_date("2026-12-31") == "31 Dec 2026"
    assert copy.deadline_when("2026-12-31", 25) == "31 Dec 2026, 25 days left"
    assert copy.deadline_when("2025-03-31", -615) == "In force since 31 Mar 2025"
    assert copy.deadline_when("2030-12-31", 1486, "after 2030") == (
        "31 Dec 2030 (after 2030), 1486 days left"
    )
    assert copy.days_left_text(1) == "1 day left"
    assert copy.verification_label("V", "2026-12-06") == (
        "Verified against official documentation (reviewed 6 Dec 2026)"
    )
    assert copy.verification_label("S", "2026-12-06") == "Confirm in official docs before applying"
