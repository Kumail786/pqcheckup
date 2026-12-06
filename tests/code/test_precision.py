"""Fixture-repo precision/recall (IMPLEMENTATION_PLAN.md §9, workstream B).

Each ``tests/fixtures/code/<lang>/`` holds ``tp_*`` files (true positives, marked ``expect:``) and
``tn_*`` files (pitfalls: comments, docstrings, look-alike names, safe APIs), plus ``expect.toml``:

* ``[[expect]] file, line, rule, severity?`` must all be found (100% recall);
* ``[[negative]] file, case`` lists the true-negative cases; ``tn_*`` files must have no finding at
  confidence >= medium;
* ``[[absent]] file, line, rule, severity?`` must not be reported.

Precision = expected findings / all findings in the language directory, and must be >= 0.90.
"""

from __future__ import annotations

import pytest

from pqcheckup.code.classify import LANGUAGES
from pqcheckup.models import Confidence

from .conftest import FIXTURES, load_expect, scan_fixture

MIN_TP = 8
MIN_TN = 6
MIN_PRECISION = 0.90


def _key(f) -> tuple[str, int, str]:
    return (f.location.path, f.location.line, f.rule_id)


@pytest.mark.parametrize("lang", LANGUAGES)
def test_fixture_dir_is_complete(lang: str) -> None:
    expect = load_expect(lang)
    assert len(expect.get("expect", [])) >= MIN_TP
    assert len(expect.get("negative", [])) >= MIN_TN
    listed = {n["file"] for n in expect["negative"]}
    on_disk = {p.name for p in (FIXTURES / lang).glob("tn_*")}
    assert listed == on_disk, "every tn_* file needs [[negative]] entries and vice versa"


@pytest.mark.parametrize("lang", LANGUAGES)
def test_recall_is_complete(lang: str) -> None:
    result = scan_fixture(lang)
    found = {_key(f): f for f in result.findings}
    missing = []
    for e in load_expect(lang)["expect"]:
        f = found.get((e["file"], e["line"], e["rule"]))
        if f is None:
            missing.append(f"{e['file']}:{e['line']} {e['rule']} not found")
        elif "severity" in e and f.severity.value != e["severity"]:
            got, want = f.severity.value, e["severity"]
            missing.append(f"{e['file']}:{e['line']} {e['rule']} severity {got} != {want}")
    assert not missing, "\n".join(missing)


@pytest.mark.parametrize("lang", LANGUAGES)
def test_precision(lang: str) -> None:
    result = scan_fixture(lang)
    expected = {(e["file"], e["line"], e["rule"]) for e in load_expect(lang)["expect"]}
    hits = [f for f in result.findings if _key(f) in expected]
    extra = [f for f in result.findings if _key(f) not in expected]
    precision = len(hits) / max(1, len(hits) + len(extra))
    detail = "\n".join(f"{f.location.path}:{f.location.line} {f.rule_id}" for f in extra)
    assert precision >= MIN_PRECISION, f"precision {precision:.2f}; unexpected:\n{detail}"


@pytest.mark.parametrize("lang", LANGUAGES)
def test_true_negatives_are_quiet(lang: str) -> None:
    result = scan_fixture(lang)
    tn_files = {n["file"] for n in load_expect(lang)["negative"]}
    loud = [
        f"{f.location.path}:{f.location.line} {f.rule_id} ({f.confidence.value})"
        for f in result.findings
        if f.location.path in tn_files and f.confidence != Confidence.LOW
    ]
    assert not loud, "\n".join(loud)


@pytest.mark.parametrize("lang", LANGUAGES)
def test_absent_findings(lang: str) -> None:
    result = scan_fixture(lang)
    for a in load_expect(lang).get("absent", []):
        bad = [
            f
            for f in result.findings
            if _key(f) == (a["file"], a["line"], a["rule"])
            and ("severity" not in a or f.severity.value == a["severity"])
        ]
        assert not bad, f"{a['file']}:{a['line']} {a['rule']} must not be reported"


@pytest.mark.parametrize("lang", LANGUAGES)
def test_fixture_findings_are_prod_context(lang: str) -> None:
    result = scan_fixture(lang)
    assert result.stats.languages.get(lang, 0) >= 1
    assert {f.context.value for f in result.findings} == {"prod"}
