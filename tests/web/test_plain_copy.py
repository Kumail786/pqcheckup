"""Plain-language copy on the web pages: the result verdict and the grade scale."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest

from pqcheckup.models import KexStatus, Report
from pqcheckup.report.copy import PLAIN_GRADE_MEANINGS
from pqcheckup.web.home import grade_scale
from pqcheckup.web.views import plain_verdict

BANNED = ("quantum-safe", "quantum safe", "compliant", "q-day")


def _report(grade: str, *statuses: KexStatus | None, host: str = "shop.example") -> Report:
    endpoints = [
        SimpleNamespace(host=host, tls=None if s is None else SimpleNamespace(kex_status=s))
        for s in statuses
    ]
    summary = SimpleNamespace(overall_grade=SimpleNamespace(value=grade))
    return cast(Report, SimpleNamespace(summary=summary, endpoints=endpoints))


def _words(v: dict[str, Any]) -> str:
    return " ".join(str(x) for x in v.values()).lower()


def test_ready_site_says_nothing_to_do() -> None:
    v = plain_verdict(_report("A", KexStatus.PQ_DEFAULT))
    assert v["title"] == "shop.example is ready for quantum computers."
    assert "Nothing to do right now." in v["means"]
    assert v["meaning"] == PLAIN_GRADE_MEANINGS["A"]


@pytest.mark.parametrize(
    ("grade", "status"),
    [
        ("D", KexStatus.CLASSICAL_ONLY),
        ("B", KexStatus.PQ_SUPPORTED_NOT_PREFERRED),
        ("F", KexStatus.NO_TLS13),
        ("C", KexStatus.PQ_OBSOLETE_ONLY),
    ],
)
def test_at_risk_site_explains_the_consequence_and_who_acts(grade: str, status: KexStatus) -> None:
    v = plain_verdict(_report(grade, status))
    assert "could decrypt it once a large quantum computer exists" in v["means"]
    assert "developer or hosting provider" in v["means"]


def test_capped_grade_does_not_claim_traffic_is_at_risk() -> None:
    # Post-quantum by default, but TLS 1.0 is still on: the grade drops, the traffic is fine.
    v = plain_verdict(_report("B", KexStatus.PQ_DEFAULT))
    assert v["title"] == "shop.example is almost ready for quantum computers."
    assert "could decrypt" not in v["means"]
    assert "Something else lowers the grade" in v["means"]


def test_not_graded_is_not_a_no() -> None:
    v = plain_verdict(_report("?", KexStatus.INCONCLUSIVE))
    assert v["title"] == "We could not get a clear answer from shop.example."
    assert "does not mean it is not ready" in v["means"]


@pytest.mark.parametrize("grade", ["A", "B", "C", "D", "F", "?"])
def test_plain_copy_follows_the_copy_rules(grade: str) -> None:
    for status in (KexStatus.PQ_DEFAULT, KexStatus.CLASSICAL_ONLY, None):
        text = _words(plain_verdict(_report(grade, status)))
        assert not any(b in text for b in BANNED), text
    for _, meaning in grade_scale():
        assert not any(b in meaning.lower() for b in BANNED)
    # Every grade the scale shows is worded for people who are not engineers.
    assert [g for g, _ in grade_scale()] == ["A", "B", "C", "D", "F"]
    assert all("key exchange" not in m for _, m in grade_scale())
