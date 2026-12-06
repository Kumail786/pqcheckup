"""HTTP/3 notes: what a site's HTTP/3 (QUIC) endpoint gives browsers, next to the TCP result.

Real case (6 Dec 2026): a bank's www host behind Cloudflare had TLS 1.3 off over TCP (TLS 1.2 only)
but advertised ``alt-svc: h3=":443"``; Chrome used HTTP/3 and got X25519MLKEM768. We now test
HTTP/3 ourselves. The grade always stays based on TCP (PLAN §6).
"""

from __future__ import annotations

import dataclasses

import pytest

from pqcheckup.knowledge import load_knowledge
from pqcheckup.models import (
    Category,
    Confidence,
    EndpointResult,
    Http3Result,
    KexStatus,
    ProbeOutcome,
    ProbeResult,
    Severity,
)
from pqcheckup.report import copy
from pqcheckup.risk.endpoint_findings import advertises_http3, findings_for_endpoint
from pqcheckup.risk.grading import grade_endpoint
from tests.report.test_copy import _check
from tests.risk.factories import endpoint, endpoint_stems

KB = load_knowledge()
H3_RULES = {"TLS-H3-ADVERTISED", "TLS-H3-PQ-ONLY", "TLS-H3-CLASSICAL"}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ('h3=":443"; ma=86400', True),
        ('h2=":443", h3=":443"; ma=86400', True),
        ('H3=":8443"', True),
        ('h3-29=":443"', False),
        ('h2=":443"', False),
        ("", False),
    ],
)
def test_advertises_http3(value: str, expected: bool) -> None:
    assert advertises_http3({"alt-svc": value} if value else {}) is expected


def _hrr(name: str, group: int) -> ProbeResult:
    return ProbeResult(name=name, outcome=ProbeOutcome.HRR, is_hrr=True, selected_group=group)


def h3_pq() -> Http3Result:
    return Http3Result(
        port=443,
        tested=True,
        kex_status=KexStatus.PQ_DEFAULT,
        preferred_group=0x11EC,
        preferred_group_name="X25519MLKEM768",
        pq_groups=[0x11EC],
        probes=[_hrr("h3:preference", 0x11EC)],
    )


def h3_classical() -> Http3Result:
    refused = ProbeResult(name="h3:pq", outcome=ProbeOutcome.ALERT, alert=40)
    return Http3Result(
        port=443,
        tested=True,
        kex_status=KexStatus.CLASSICAL_ONLY,
        preferred_group=0x001D,
        preferred_group_name="x25519",
        probes=[_hrr("h3:preference", 0x001D), refused],
    )


def h3_unreachable() -> Http3Result:
    timeout = ProbeResult(
        name="h3:preference", outcome=ProbeOutcome.TIMEOUT, detail="no QUIC answer within 3.0 s"
    )
    return Http3Result(
        port=443,
        kex_status=KexStatus.UNREACHABLE,
        probes=[timeout],
        error="no QUIC answer within 3.0 s (UDP may be blocked)",
    )


def h3_not_allowed() -> Http3Result:
    return Http3Result(
        port=9443, error="offered on UDP port 9443; only ports 443 and 8443 are tested"
    )


def _with(stem: str, h3: Http3Result | None) -> EndpointResult:
    ep = endpoint(stem)
    headers = dict(ep.http_headers or {})
    headers["alt-svc"] = 'h3=":443"; ma=86400'
    return dataclasses.replace(ep, http_headers=headers, http3=h3)


def _findings(ep: EndpointResult) -> dict[str, object]:
    return {f.rule_id: f for f in findings_for_endpoint(ep, KB)}


# --------------------------------------------------------------------------- not tested
def test_no_tls13_with_h3_gets_info_note_and_verdict_hint() -> None:
    ep = _with("endpoint_no_tls13_nginx_ubuntu", None)
    findings = _findings(ep)
    assert "TLS-NO-TLS13" in findings  # the real problem is still reported
    note = findings["TLS-H3-ADVERTISED"]
    assert note.severity == Severity.INFO
    assert note.remediation_ids == []
    assert "HTTP/3" in note.message and "still matters" in note.message
    assert "could not test" not in note.message
    verdict = copy.target_verdict(ep, "F", [])
    assert "HTTP/3 is offered" in verdict


def test_pq_default_with_h3_gets_no_note() -> None:
    ep = _with("endpoint_pq_default_sucuri", None)
    assert not H3_RULES & set(_findings(ep))
    assert "HTTP/3" not in copy.target_verdict(ep, "A", [])


def test_no_h3_header_no_note() -> None:
    ep = endpoint("endpoint_no_tls13_nginx_ubuntu")
    assert not H3_RULES & set(_findings(ep))


@pytest.mark.parametrize(
    ("h3", "why"),
    [
        (h3_unreachable(), "We could not test HTTP/3: it did not answer us over UDP."),
        (h3_not_allowed(), "We could not test HTTP/3: it is offered on a host or port we do"),
    ],
)
def test_failed_http3_test_keeps_the_vague_note(h3: Http3Result, why: str) -> None:
    ep = _with("endpoint_no_tls13_nginx_ubuntu", h3)
    findings = _findings(ep)
    note = findings["TLS-H3-ADVERTISED"]
    assert why in note.message and "still matters" in note.message
    assert note.evidence["http3_error"] == h3.error
    assert {"TLS-H3-PQ-ONLY", "TLS-H3-CLASSICAL"}.isdisjoint(findings)
    assert "HTTP/3 is offered" in copy.target_verdict(ep, "F", [])


# --------------------------------------------------------------------------- tested
def test_h3_pq_while_tcp_has_no_tls13_replaces_the_vague_note() -> None:
    ep = _with("endpoint_no_tls13_nginx_ubuntu", h3_pq())
    findings = _findings(ep)
    assert "TLS-H3-ADVERTISED" not in findings
    note = findings["TLS-H3-PQ-ONLY"]
    assert (note.category, note.severity, note.confidence) == (
        Category.PQ,
        Severity.INFO,
        Confidence.HIGH,
    )
    assert note.remediation_ids == [] and note.algorithm == "X25519MLKEM768"
    assert note.message.startswith(
        "Browsers using HTTP/3 already get post-quantum key exchange (X25519MLKEM768)"
    )
    assert "The regular connection does not." in note.message
    assert note.evidence["udp_port"] == "443" and note.evidence["http3_group"] == "X25519MLKEM768"
    # The TCP problem and its fix stay exactly as they were.
    tcp = findings["TLS-NO-TLS13"]
    assert tcp.remediation_ids == ["tls.enable_tls13", "nginx.hybrid", "distro.ubuntu"]
    verdict = copy.target_verdict(ep, "F", [])
    assert verdict.startswith("No TLS 1.3")
    assert "Browsers using HTTP/3 already get post-quantum key exchange." in verdict


def test_h3_pq_while_tcp_supports_pq_but_prefers_classical() -> None:
    ep = _with("endpoint_pq_not_preferred_iis", h3_pq())
    assert "TLS-H3-PQ-ONLY" in _findings(ep)


@pytest.mark.parametrize("stem", ["endpoint_inconclusive", "endpoint_pq_default_legacy"])
def test_h3_pq_needs_no_note_when_tcp_is_pq_or_unclear(stem: str) -> None:
    ep = _with(stem, h3_pq())
    assert not H3_RULES & set(_findings(ep))


def test_h3_classical_too() -> None:
    ep = _with("endpoint_apache_openssl30", h3_classical())
    findings = _findings(ep)
    note = findings["TLS-H3-CLASSICAL"]
    assert (note.category, note.severity, note.confidence) == (
        Category.HYGIENE,
        Severity.INFO,
        Confidence.HIGH,
    )
    assert note.remediation_ids == [] and note.algorithm == "X25519"
    assert note.message == (
        "We also tested HTTP/3 on "
        f"{ep.host}. Browsers using HTTP/3 get x25519, a classical key exchange, too."
    )
    assert "TLS-H3-ADVERTISED" not in findings
    assert "HTTP/3 is classical too." in copy.target_verdict(ep, "D", [])


def test_h3_classical_while_tcp_is_pq() -> None:
    ep = _with("endpoint_pq_default_sucuri", h3_classical())
    note = _findings(ep)["TLS-H3-CLASSICAL"]
    assert "but not over HTTP/3" in note.message
    assert "Browsers using HTTP/3 get classical key exchange." in copy.target_verdict(ep, "A", [])


# --------------------------------------------------------------------------- grade unchanged
@pytest.mark.parametrize("stem", endpoint_stems())
@pytest.mark.parametrize(
    "h3", [h3_pq(), h3_classical(), h3_unreachable(), h3_not_allowed()], ids=str
)
def test_http3_never_changes_the_grade(stem: str, h3: Http3Result) -> None:
    plain = endpoint(stem)
    with_h3 = _with(stem, h3)
    before = grade_endpoint(plain, findings_for_endpoint(plain, KB))
    after = grade_endpoint(with_h3, findings_for_endpoint(with_h3, KB))
    assert (after.grade, after.base, after.caps) == (before.grade, before.base, before.caps)


# --------------------------------------------------------------------------- copy rules
@pytest.mark.parametrize("stem", endpoint_stems())
def test_http3_copy_follows_the_rules(stem: str) -> None:
    for h3 in (h3_pq(), h3_classical(), h3_unreachable(), h3_not_allowed(), None):
        ep = _with(stem, h3)
        for f in findings_for_endpoint(ep, KB):
            if f.rule_id in H3_RULES:
                _check(f.title)
                _check(f.message)
        _check(copy.target_verdict(ep, "B", []))
        _check(copy.http3_summary(ep))
        assert copy.http3_short(ep).startswith("HTTP/3: ")


def test_http3_summary_and_short_lines() -> None:
    ep = _with("endpoint_no_tls13_nginx_ubuntu", h3_pq())
    assert copy.http3_summary(ep).startswith(
        "Browsers using HTTP/3 (UDP port 443) get X25519MLKEM768, a post-quantum key exchange."
    )
    assert copy.http3_short(ep) == "HTTP/3: post-quantum (X25519MLKEM768)"
    classical = _with("endpoint_no_tls13_nginx_ubuntu", h3_classical())
    assert copy.http3_short(classical) == "HTTP/3: classical (x25519)"
    failed = _with("endpoint_no_tls13_nginx_ubuntu", h3_unreachable())
    assert copy.http3_short(failed).startswith("HTTP/3: could not test: no QUIC answer")
    assert copy.http3_summary(failed) == (
        "We could not test HTTP/3 on UDP port 443: it did not answer us over UDP."
    )
    not_allowed = _with("endpoint_no_tls13_nginx_ubuntu", h3_not_allowed())
    assert copy.http3_summary(not_allowed) == (
        "We did not test HTTP/3: it is offered on a host or port we do not test."
    )
    untested = _with("endpoint_no_tls13_nginx_ubuntu", None)
    assert copy.http3_short(untested) == "HTTP/3: offered, not tested"
    assert copy.http3_short(endpoint("endpoint_no_tls13_nginx_ubuntu")) == ""
    assert copy.http3_summary(endpoint("endpoint_no_tls13_nginx_ubuntu")) == ""
