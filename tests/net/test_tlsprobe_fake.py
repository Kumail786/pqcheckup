"""Probe sequence + classification against the scripted fake TLS server (IMPLEMENTATION_PLAN §9)."""

from __future__ import annotations

import time

import pytest

from pqcheckup import constants
from pqcheckup.models import (
    EndpointResult,
    GroupSupport,
    KexStatus,
    ProbeOutcome,
    ProbeResult,
    ResolvedTarget,
    ScanOptions,
    TlsResult,
)
from pqcheckup.net.connect import ConnectionGate
from pqcheckup.net.tlsprobe import classify_kex_status, probe_tls, version_support
from tests.conftest import golden_stems, load_golden
from tests.net.fake_tls import ALL_PQ, Behavior, FakeTlsServer

OPTS = ScanOptions(timeout_s=1.0, endpoint_budget_s=20)


def _run(behavior: Behavior, options: ScanOptions = OPTS) -> tuple[TlsResult, FakeTlsServer]:
    with FakeTlsServer(behavior) as srv:
        tls = probe_tls(srv.target(), options)
    return tls, srv


def _support(tls: TlsResult) -> dict[int, GroupSupport]:
    return {g.code: g.support for g in tls.groups}


# --------------------------------------------------------------------------- §9 scenarios
def test_hrr_for_pq_group_is_pq_default() -> None:
    tls, srv = _run(Behavior(tls13_groups=frozenset({0x001D, 0x0017, 0x11EC})))
    assert tls.kex_status == KexStatus.PQ_DEFAULT
    assert tls.reachable
    assert tls.control is not None and tls.control.name == "control:x25519" and tls.control.is_hrr
    support = _support(tls)
    assert support[0x11EC] == GroupSupport.SUPPORTED
    assert all(support[c] == GroupSupport.NOT_SUPPORTED for c in ALL_PQ - {0x11EC})
    assert tls.preference is not None and tls.preference.selected_group == 0x11EC
    assert tls.realistic_status == "ok"
    assert tls.realistic is not None
    assert tls.realistic.outcome == ProbeOutcome.SERVER_HELLO
    assert tls.realistic.server_share_len == 1120
    assert tls.realistic.key_share_groups == [0x11EC, 0x001D]
    assert tls.preferred_group == 0x11EC and tls.preferred_group_name == "X25519MLKEM768"
    assert tls.versions.tls1_3 is True and tls.versions.tls1_2 is True
    assert tls.versions.tls1_1 is False and tls.versions.tls1_0 is False
    assert tls.errors == []
    # The realistic hello really carried a 1216-byte ML-KEM-768 + X25519 share.
    big = [r.hello for r in srv.records if r.hello and r.hello.key_shares]
    assert big and big[0].key_shares == {0x11EC: 1216, 0x001D: 32}


def test_alert_40_for_pq_groups_is_classical_only() -> None:
    tls, _ = _run(Behavior(tls13_groups=frozenset({0x001D, 0x0017})))
    assert tls.kex_status == KexStatus.CLASSICAL_ONLY
    assert set(_support(tls).values()) == {GroupSupport.NOT_SUPPORTED}
    assert all(
        g.probe is not None and g.probe.alert == 40 and g.probe.attempts == 1 for g in tls.groups
    )
    assert tls.preferred_group == 0x001D
    assert tls.realistic is not None and tls.realistic.selected_group == 0x001D


def test_alert_70_is_no_tls13() -> None:
    tls, srv = _run(Behavior(tls13=False, legacy_versions=frozenset({0x0303})))
    assert tls.kex_status == KexStatus.NO_TLS13
    assert tls.control is not None and tls.control.alert == 70
    assert set(_support(tls).values()) == {GroupSupport.NOT_TESTED}
    assert tls.realistic_status == "skipped:no-tls13"
    assert tls.preference is None and tls.realistic is None
    assert tls.versions.tls1_3 is False and tls.versions.tls1_2 is True
    # Only controls + 3 version probes: no PQ group probes are wasted on a TLS 1.2 server.
    assert len(srv.records) == 5


def test_rst_on_pq_only_is_inconclusive() -> None:
    tls, _ = _run(Behavior(tls13_groups=frozenset({0x001D, 0x0017}), rst_on_groups=ALL_PQ))
    assert tls.kex_status == KexStatus.INCONCLUSIVE
    for g in tls.groups:
        assert g.support == GroupSupport.INCONCLUSIVE
        assert g.probe is not None and g.probe.outcome == ProbeOutcome.RESET
        assert g.probe.attempts == 2  # retried once
    assert tls.realistic_status == "failed"
    assert any("no clear answer" in e for e in tls.errors)


def test_unclear_pq_rejection_but_browser_like_hello_gets_classical() -> None:
    # Seen live (a payments site): every post-quantum-only hello is answered with close_notify,
    # so the group probes are inconclusive, but a browser-like hello carrying an X25519MLKEM768
    # key share gets x25519. Real clients get classical key exchange: grade it as such.
    tls, _ = _run(Behavior(tls13_groups=frozenset({0x001D, 0x0017}), group_reject_alert=0))
    assert all(
        g.support == GroupSupport.INCONCLUSIVE for g in tls.groups if g.kind == "pq_standard"
    )
    assert tls.realistic_status == "ok"
    assert tls.realistic is not None and tls.realistic.selected_group == 0x001D
    assert tls.kex_status == KexStatus.CLASSICAL_ONLY
    assert classify_kex_status(tls) == KexStatus.CLASSICAL_ONLY


def test_unclear_pq_rejection_without_realistic_probe_stays_inconclusive() -> None:
    behavior = Behavior(tls13_groups=frozenset({0x001D, 0x0017}), group_reject_alert=0)
    tls, _ = _run(behavior, ScanOptions(timeout_s=1.0, endpoint_budget_s=20, realistic_probe=False))
    assert tls.realistic_status == "skipped:disabled"
    assert tls.kex_status == KexStatus.INCONCLUSIVE


def test_silence_on_large_hello_fails_realistic_probe() -> None:
    tls, _ = _run(Behavior(silent_over=1000))
    assert tls.kex_status == KexStatus.PQ_DEFAULT  # preference probe still says X25519MLKEM768
    assert tls.realistic_status == "failed"
    assert tls.realistic is not None
    assert tls.realistic.outcome == ProbeOutcome.TIMEOUT
    assert tls.realistic.attempts == 2
    assert tls.preferred_group == 0x11EC
    assert any("full-size post-quantum ClientHello" in e for e in tls.errors)


def test_kyber_draft_only_is_pq_obsolete_only() -> None:
    tls, _ = _run(Behavior(tls13_groups=frozenset({0x6399}), legacy_versions=frozenset()))
    assert tls.kex_status == KexStatus.PQ_OBSOLETE_ONLY
    support = _support(tls)
    assert support[0x6399] == GroupSupport.SUPPORTED
    assert support[0x11EC] == GroupSupport.NOT_SUPPORTED
    # Controls were rejected (alert 40) but the 0x6399 HRR proves TLS 1.3.
    assert tls.control is not None and tls.control.alert == 40
    assert tls.versions.tls1_3 is True


# --------------------------------------------------------------------------- more behaviour
def test_server_preference_for_classical_is_pq_supported_not_preferred() -> None:
    tls, _ = _run(Behavior(server_preference=(0x001D, 0x11EC, 0x0017)))
    assert tls.kex_status == KexStatus.PQ_SUPPORTED_NOT_PREFERRED
    assert tls.preferred_group == 0x001D


def test_legacy_versions_detected_with_sentinel() -> None:
    tls, _ = _run(Behavior(legacy_versions=frozenset({0x0301, 0x0302, 0x0303})))
    assert (tls.versions.tls1_0, tls.versions.tls1_1, tls.versions.tls1_2) == (True, True, True)
    by_name = {p.name: p for p in tls.legacy_probes}
    assert list(by_name) == ["version:tls1.2", "version:tls1.1", "version:tls1.0"]
    assert by_name["version:tls1.2"].downgrade_sentinel
    assert by_name["version:tls1.2"].offered_groups == [0x001D, 0x0017, 0x0018]


def test_tls12_only_server_answering_alert_40_is_no_tls13() -> None:
    tls, srv = _run(Behavior(tls13=False, no_tls13_alert=40))
    assert tls.kex_status == KexStatus.NO_TLS13
    assert tls.versions.tls1_2 is True
    # TLS 1.2 without the downgrade sentinel proves "no TLS 1.3": no PQ group probes are sent.
    assert set(_support(tls).values()) == {GroupSupport.NOT_TESTED}
    assert len(srv.records) == 5


def test_alert_40_controls_with_sentinel_still_probe_groups() -> None:
    # TLS 1.3 server that supports neither control group but marks TLS 1.2 with the sentinel.
    tls, _ = _run(Behavior(tls13_groups=frozenset({0x11EC})))
    assert tls.control is not None and tls.control.alert == 40
    assert tls.kex_status == KexStatus.PQ_DEFAULT
    assert _support(tls)[0x11EC] == GroupSupport.SUPPORTED
    assert tls.preference is not None and tls.preference.selected_group == 0x11EC


def test_garbage_server_is_inconclusive() -> None:
    tls, _ = _run(Behavior(raw_reply=b"HTTP/1.1 400 Bad Request\r\n\r\n"))
    assert tls.reachable
    assert tls.kex_status == KexStatus.INCONCLUSIVE
    assert tls.control is not None and tls.control.outcome == ProbeOutcome.MALFORMED
    assert tls.control.attempts == 2
    assert any("middlebox" in e for e in tls.errors)


def test_silent_server_times_out_and_is_inconclusive() -> None:
    opts = ScanOptions(timeout_s=0.5, endpoint_budget_s=20)
    start = time.monotonic()
    tls, _ = _run(Behavior(silent_always=True), opts)
    assert tls.kex_status == KexStatus.INCONCLUSIVE
    assert tls.control is not None and tls.control.outcome == ProbeOutcome.TIMEOUT
    assert time.monotonic() - start < 10


def test_closed_port_is_unreachable(free_port: int) -> None:
    target = ResolvedTarget("closed.test", "127.0.0.1", free_port, ("127.0.0.1",))
    tls = probe_tls(target, OPTS)
    assert not tls.reachable
    assert tls.kex_status == KexStatus.UNREACHABLE
    assert tls.control is not None and tls.control.attempts == 2
    assert "could not open a TCP connection" in tls.errors[0]
    assert set(_support(tls).values()) == {GroupSupport.NOT_TESTED}


def test_realistic_skips() -> None:
    with FakeTlsServer(Behavior()) as srv:
        off = probe_tls(srv.target(), ScanOptions(timeout_s=1, realistic_probe=False))
        no_mlkem = probe_tls(srv.target(), OPTS, mlkem_ok=lambda: False)
    assert off.realistic_status == "skipped:disabled" and off.realistic is None
    assert no_mlkem.realistic_status == "skipped:mlkem-unavailable"
    # Without the realistic probe the preference HRR decides.
    assert off.kex_status == KexStatus.PQ_DEFAULT and off.preferred_group == 0x11EC


# --------------------------------------------------------------------------- scheduling
def test_pacing_and_parallelism() -> None:
    opts = ScanOptions(timeout_s=1.0, endpoint_budget_s=20, max_parallel=4)
    gate = ConnectionGate(opts.max_parallel, deadline=time.monotonic() + 20)
    with FakeTlsServer(Behavior()) as srv:
        tls = probe_tls(srv.target(), opts, gate=gate)
        records = srv.records
    assert tls.kex_status == KexStatus.PQ_DEFAULT
    assert gate.max_open_seen <= 4
    gaps = [b - a for a, b in zip(gate.starts, gate.starts[1:], strict=False)]
    assert gaps and min(gaps) >= 0.049
    # 1 control + 8 groups + preference + realistic + 3 versions, no retries needed.
    assert len(gate.starts) == len(records) == 14


def test_budget_exhaustion_skips_remaining_probes() -> None:
    opts = ScanOptions(timeout_s=0.6, endpoint_budget_s=1.5)
    start = time.monotonic()
    tls, _ = _run(
        Behavior(tls13_groups=frozenset({0x001D}), rst_on_groups=ALL_PQ, silent_over=0), opts
    )
    elapsed = time.monotonic() - start
    assert elapsed < 1.5 + 1.0
    assert tls.control is not None and tls.control.outcome in (
        ProbeOutcome.TIMEOUT,
        ProbeOutcome.SKIPPED,
    )


def test_budget_spent_mid_scan_marks_probes_skipped() -> None:
    opts = ScanOptions(timeout_s=0.8, endpoint_budget_s=2.0, max_parallel=1)
    tls, _ = _run(Behavior(tls13_groups=frozenset({0x001D}), rst_on_groups=ALL_PQ), opts)
    outcomes = [g.probe.outcome for g in tls.groups if g.probe is not None]
    assert ProbeOutcome.SKIPPED in outcomes or len(outcomes) < len(constants.PQ_PROBE_GROUPS)
    skipped = [g for g in tls.groups if g.probe and g.probe.outcome == ProbeOutcome.SKIPPED]
    assert all(g.support == GroupSupport.INCONCLUSIVE for g in skipped)
    assert any("budget" in e for e in tls.errors)


# --------------------------------------------------------------------------- pure functions
@pytest.mark.parametrize("name", [n for n in golden_stems() if n.startswith("endpoint_")])
def test_classify_matches_golden(name: str) -> None:
    ep = load_golden(name)
    assert isinstance(ep, EndpointResult) and ep.tls is not None
    assert classify_kex_status(ep.tls) == ep.tls.kex_status


def _p(outcome: ProbeOutcome, **kw: object) -> ProbeResult:
    return ProbeResult(name="version:x", outcome=outcome, **kw)  # type: ignore[arg-type]


def test_version_support_rules() -> None:
    sh = ProbeOutcome.SERVER_HELLO
    assert version_support(_p(sh, selected_version=0x0301), 0x0301) is True
    assert version_support(_p(sh, selected_version=0x0303), 0x0302) is None  # higher: odd
    assert version_support(_p(sh, selected_version=0x0301), 0x0303) is False
    for code in (40, 70, 71):
        assert version_support(_p(ProbeOutcome.ALERT, alert=code), 0x0301) is False
    assert version_support(_p(ProbeOutcome.ALERT, alert=112), 0x0301) is None
    assert version_support(_p(ProbeOutcome.RESET), 0x0301) is None
    assert version_support(None, 0x0301) is None
