"""Live end-to-end: public API -> real network -> grades (observed 6 Dec 2026).

Run with ``pytest -m network tests/test_e2e_live.py``. Sites change; if one drifts, re-probe
and update the expectation with a dated note rather than loosening the assertion.

Only large public sites are named here. When ``PQCHECKUP_LIVE_HOSTS`` names a private TOML file
(see ``tests/helpers/live_hosts.py``), its hosts that have a ``grade`` join the same scan, and
their expected findings and remediations are checked too. The expected overall grade is the
worst expected grade of the hosts actually scanned.
"""

from __future__ import annotations

import pytest

from pqcheckup import api
from pqcheckup.models import ScanOptions
from tests.helpers.live_hosts import LiveHost, live_host_params, load_live_hosts, worst_grade

pytestmark = pytest.mark.network

PUBLIC_EXPECTED = {
    "google.com": "B",  # PQ by default, TLS 1.0/1.1 still accepted
    "cloudflare.com": "B",  # same
    "github.com": "D",  # classical x25519 only
}
PRIVATE_HOSTS = [h for h in load_live_hosts() if h.grade is not None]
EXPECTED = {**PUBLIC_EXPECTED, **{h.host: str(h.grade) for h in PRIVATE_HOSTS}}


@pytest.fixture(scope="module")
def report():
    return api.scan(domains=list(EXPECTED), options=ScanOptions())


@pytest.mark.parametrize(("host", "grade"), sorted(EXPECTED.items()))
def test_live_grade(report, host: str, grade: str) -> None:
    got = report.summary.domain_grades[f"{host}:443"].grade.value
    assert got == grade, f"{host}: expected {grade}, got {got}"


def test_overall_grade_is_worst(report) -> None:
    assert report.summary.overall_grade.value == worst_grade(EXPECTED.values())


def test_no_http3_notes_where_tcp_is_already_pq(report) -> None:
    h3_rules = {"TLS-H3-PQ-ONLY", "TLS-H3-CLASSICAL", "TLS-H3-ADVERTISED"}
    for host in PUBLIC_EXPECTED:
        rules = {f.rule_id for f in report.findings if f.target == f"{host}:443"}
        assert not rules & h3_rules, host


@pytest.mark.parametrize("expected", live_host_params(PRIVATE_HOSTS))
def test_private_host_findings(report, expected: LiveHost) -> None:
    """Data-driven: rule ids, algorithms and remediations expected for a private host."""
    findings = [f for f in report.findings if f.target == f"{expected.host}:443"]
    rules = {f.rule_id for f in findings}
    assert set(expected.findings_include) <= rules, rules
    assert not set(expected.findings_exclude) & rules, rules
    for rule_id, algorithm in expected.finding_algorithms.items():
        assert any(f.rule_id == rule_id and f.algorithm == algorithm for f in findings), rule_id
    finding_ids = {f.id for f in findings}
    for remediation_id in expected.remediations_include:
        assert any(
            r.id == remediation_id and finding_ids & set(r.finding_ids) for r in report.remediations
        ), remediation_id


@pytest.mark.parametrize("fmt", ["html", "json", "cbom", "sarif", "md"])
def test_every_format_renders(report, fmt: str) -> None:
    out = api.render(report, fmt)
    assert out and len(out) > 200
