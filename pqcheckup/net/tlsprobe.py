"""TLS probe sequence and key-exchange classification (IMPLEMENTATION_PLAN §5.3).

Probe order (one TCP connection each, stopped at the server's first flight):

1. ``control:x25519``      TLS 1.3 hello, groups [x25519], empty key_share
2. ``control:secp256r1``   same with [secp256r1]; only when #1 got no HelloRetryRequest
3-5. ``version:tls1.2/1.1/1.0``  legacy hellos without supported_versions
6-13. ``group:0x....``     TLS 1.3 hello offering ONE group of ``PQ_PROBE_GROUPS``
14. ``preference``         [X25519MLKEM768, x25519], empty key_share -> the server's pick
15. ``realistic``          [X25519MLKEM768, x25519, secp256r1] with real 1216 B + 32 B shares

Scheduling: every connection goes through a :class:`ConnectionGate` (≤ ``max_parallel`` at once,
50 ms between starts, endpoint budget). Each attempt's timeout is ``min(timeout_s, budget left)``.
Only non-alert failures are retried, once, after 300 ms. When the budget is spent the remaining
probes are ``SKIPPED``.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from pqcheckup import constants
from pqcheckup.errors import BlockedAddress
from pqcheckup.models import (
    GroupResult,
    GroupSupport,
    KexStatus,
    ProbeOutcome,
    ProbeResult,
    ProgressFn,
    ResolvedTarget,
    ScanOptions,
    TlsResult,
    TlsVersions,
    group_kind,
    group_name,
)
from pqcheckup.net.connect import (
    BudgetExceeded,
    ConnectionGate,
    SocketWatchdog,
    describe_socket_error,
    open_tcp,
)
from pqcheckup.net.mlkem_share import (
    X25519MLKEM768,
    X25519MLKEM768_SERVER_SHARE_LEN,
    mlkem_available,
    realistic_key_shares,
)
from pqcheckup.net.tlswire import (
    LEGACY_HELLO_GROUPS,
    TLS10,
    TLS11,
    TLS12,
    build_client_hello_legacy,
    build_client_hello_tls13,
    parse_server_response,
    read_server_flight,
)

__all__ = [
    "RETRY_DELAY_S",
    "ProbeSpec",
    "classify_kex_status",
    "preferred_group_of",
    "probe_tls",
    "run_probe",
    "version_support",
]

RETRY_DELAY_S = 0.3
RETRYABLE = frozenset(
    {
        ProbeOutcome.CLOSED,
        ProbeOutcome.RESET,
        ProbeOutcome.TIMEOUT,
        ProbeOutcome.MALFORMED,
        ProbeOutcome.ERROR,
    }
)
VERSION_REJECT_ALERTS = frozenset({40, 70, 71})
NO_TLS13_ALERT = 70
VERSION_PROBES = (("version:tls1.2", TLS12), ("version:tls1.1", TLS11), ("version:tls1.0", TLS10))


@dataclass(frozen=True)
class ProbeSpec:
    """One ClientHello shape. ``legacy_version`` set -> pre-1.3 hello; else TLS 1.3 only."""

    name: str
    groups: tuple[int, ...]
    legacy_version: int | None = None
    realistic: bool = False

    def build(self, host: str) -> tuple[bytes, list[int]]:
        """Return (hello bytes, key_share groups)."""
        if self.legacy_version is not None:
            return build_client_hello_legacy(host, self.legacy_version), []
        shares = realistic_key_shares() if self.realistic else {}
        hello = build_client_hello_tls13(host, self.groups, shares)
        return hello, [g for g in self.groups if g in shares]


def control_spec(group: int) -> ProbeSpec:
    return ProbeSpec(f"control:{group_name(group)}", (group,))


def group_spec(code: int) -> ProbeSpec:
    return ProbeSpec(f"group:0x{code:04x}", (code,))


PREFERENCE_SPEC = ProbeSpec("preference", tuple(constants.PREFERENCE_PROBE_GROUPS))
REALISTIC_SPEC = ProbeSpec("realistic", tuple(constants.REALISTIC_PROBE_GROUPS), realistic=True)


def _legacy_spec(name: str, version: int) -> ProbeSpec:
    return ProbeSpec(name, LEGACY_HELLO_GROUPS, legacy_version=version)


# --------------------------------------------------------------------------- single probe
@dataclass
class _Attempt:
    result: ProbeResult
    connected: bool


def _elapsed_ms(start: float) -> int:
    return max(0, int((time.monotonic() - start) * 1000))


def run_probe(
    target: ResolvedTarget, spec: ProbeSpec, timeout_s: float, options: ScanOptions
) -> tuple[ProbeResult, bool]:
    """One attempt of ``spec``. Returns (result, tcp_connected). Never raises."""
    attempt = _run_once(target, spec, timeout_s, options)
    return attempt.result, attempt.connected


def _run_once(
    target: ResolvedTarget, spec: ProbeSpec, timeout_s: float, options: ScanOptions
) -> _Attempt:
    start = time.monotonic()
    deadline = start + timeout_s
    try:
        hello, share_groups = spec.build(target.host)
    except Exception as exc:  # e.g. ML-KEM key generation failed on this build
        result = ProbeResult(
            name=spec.name,
            outcome=ProbeOutcome.ERROR,
            offered_groups=list(spec.groups),
            detail=f"could not build ClientHello: {type(exc).__name__}",
        )
        return _Attempt(result, False)

    def finish(outcome: ProbeOutcome, detail: str, connected: bool) -> _Attempt:
        res = ProbeResult(
            name=spec.name,
            outcome=outcome,
            offered_groups=list(spec.groups),
            key_share_groups=share_groups,
            elapsed_ms=_elapsed_ms(start),
            detail=detail,
        )
        return _Attempt(res, connected)

    try:
        sock = open_tcp(target, timeout_s, options.ip_policy)
    except BlockedAddress as exc:
        return finish(ProbeOutcome.ERROR, str(exc), False)
    except TimeoutError:
        return finish(ProbeOutcome.TIMEOUT, f"TCP connect timed out after {timeout_s:.1f} s", False)
    except ConnectionResetError:
        return finish(ProbeOutcome.RESET, "connection reset during TCP connect", False)
    except OSError as exc:
        return finish(
            ProbeOutcome.ERROR, f"TCP connect failed: {describe_socket_error(exc)}", False
        )

    data = b""
    try:
        with SocketWatchdog(sock, deadline) as watchdog:
            try:
                sock.sendall(hello)
                data = read_server_flight(sock, deadline - time.monotonic())
            except TimeoutError:
                return finish(ProbeOutcome.TIMEOUT, f"no response within {timeout_s:.1f} s", True)
            except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
                if watchdog.fired:
                    return finish(
                        ProbeOutcome.TIMEOUT, f"no response within {timeout_s:.1f} s", True
                    )
                return finish(ProbeOutcome.RESET, "connection reset by peer", True)
            except OSError as exc:
                if watchdog.fired:
                    return finish(
                        ProbeOutcome.TIMEOUT, f"no response within {timeout_s:.1f} s", True
                    )
                return finish(ProbeOutcome.ERROR, describe_socket_error(exc), True)
            if watchdog.fired and not data:
                return finish(ProbeOutcome.TIMEOUT, f"no response within {timeout_s:.1f} s", True)
    finally:
        sock.close()

    result = parse_server_response(data, name=spec.name)
    result.offered_groups = list(spec.groups)
    result.key_share_groups = share_groups
    result.elapsed_ms = _elapsed_ms(start)
    return _Attempt(result, True)


def _run_with_retry(
    target: ResolvedTarget, spec: ProbeSpec, options: ScanOptions, gate: ConnectionGate
) -> _Attempt:
    """Run ``spec`` through the gate; retry once (after 300 ms) on a non-alert failure."""
    connected = False
    last: ProbeResult | None = None
    attempts = 0
    while True:
        try:
            with gate.slot() as left:
                attempts += 1
                attempt = _run_once(target, spec, min(options.timeout_s, left), options)
        except BudgetExceeded as exc:
            if last is not None:  # keep the real answer we already have
                last.attempts = attempts
                return _Attempt(last, connected)
            skipped = ProbeResult(
                name=spec.name,
                outcome=ProbeOutcome.SKIPPED,
                offered_groups=list(spec.groups),
                attempts=0,
                detail=str(exc),
            )
            return _Attempt(skipped, connected)
        connected = connected or attempt.connected
        last = attempt.result
        if last.outcome in RETRYABLE and attempts < 2 and not gate.expired():
            gate.sleep(RETRY_DELAY_S)
            if not gate.expired():
                continue
        last.attempts = attempts
        return _Attempt(last, connected)


# --------------------------------------------------------------------------- interpretation
def version_support(probe: ProbeResult | None, offered: int) -> bool | None:
    """§5.3 rows 3-5: ServerHello at the offered version -> True; refusal -> False; else None."""
    if probe is None:
        return None
    if probe.outcome == ProbeOutcome.SERVER_HELLO and not probe.is_hrr:
        if probe.selected_version == offered:
            return True
        if probe.selected_version is not None and probe.selected_version < offered:
            return False
        return None
    if probe.outcome == ProbeOutcome.ALERT and probe.alert in VERSION_REJECT_ALERTS:
        return False
    return None


def _group_support(code: int, probe: ProbeResult | None, tls13: bool) -> GroupSupport:
    if probe is None:
        return GroupSupport.NOT_TESTED
    if probe.is_hrr and probe.selected_group == code:
        return GroupSupport.SUPPORTED
    if (
        probe.outcome == ProbeOutcome.ALERT
        and probe.alert in constants.GROUP_REJECT_ALERTS
        and tls13
    ):
        return GroupSupport.NOT_SUPPORTED
    return GroupSupport.INCONCLUSIVE


def preferred_group_of(tls: TlsResult) -> int | None:
    """``realistic.selected_group`` if that probe is ok, else the preference HRR's group."""
    if tls.realistic_status == "ok" and tls.realistic is not None:
        return tls.realistic.selected_group
    if tls.preference is not None and tls.preference.is_hrr:
        return tls.preference.selected_group
    return None


def _tls12_sentinel(tls: TlsResult) -> bool:
    return any(p.name == "version:tls1.2" and p.downgrade_sentinel for p in tls.legacy_probes)


def _realistic_refused_pq(tls: TlsResult) -> bool:
    """The browser-like probe handed the server an X25519MLKEM768 key share and it chose a
    classical group anyway.

    Some servers answer a post-quantum-only hello with something other than a clean rejection
    (for example a close_notify alert), which leaves the per-group probes inconclusive. A real
    client that offers both still ends up with classical key exchange, so that is the result.
    """
    probe = tls.realistic
    if tls.realistic_status != "ok" or probe is None or probe.selected_group is None:
        return False
    if probe.outcome not in (ProbeOutcome.SERVER_HELLO, ProbeOutcome.HRR):
        return False
    return X25519MLKEM768 in probe.key_share_groups and group_kind(probe.selected_group) not in (
        "pq_standard",
        "pq_obsolete",
    )


def classify_kex_status(tls: TlsResult) -> KexStatus:
    """Pure §5.3 classification of a :class:`TlsResult` into a :class:`KexStatus`."""
    if not tls.reachable:
        return KexStatus.UNREACHABLE
    control = tls.control
    tls13 = bool(control is not None and control.is_hrr) or any(
        g.probe is not None and g.probe.is_hrr for g in tls.groups
    )
    if any(g.kind == "pq_standard" and g.support == GroupSupport.SUPPORTED for g in tls.groups):
        preferred = preferred_group_of(tls)
        if preferred is None:
            preferred = tls.preferred_group
        if preferred is not None and group_kind(preferred) == "pq_standard":
            return KexStatus.PQ_DEFAULT
        return KexStatus.PQ_SUPPORTED_NOT_PREFERRED
    if not tls13:
        if control is not None and (
            control.alert == NO_TLS13_ALERT
            or (
                control.outcome == ProbeOutcome.ALERT
                and tls.versions.tls1_2
                and not _tls12_sentinel(tls)
            )
        ):
            return KexStatus.NO_TLS13
        return KexStatus.INCONCLUSIVE
    if any(
        g.kind == "pq_standard" and g.support == GroupSupport.INCONCLUSIVE for g in tls.groups
    ) and not _realistic_refused_pq(tls):
        return KexStatus.INCONCLUSIVE
    if any(g.kind == "pq_obsolete" and g.support == GroupSupport.SUPPORTED for g in tls.groups):
        return KexStatus.PQ_OBSOLETE_ONLY
    return KexStatus.CLASSICAL_ONLY


def _pick_control(controls: Sequence[ProbeResult]) -> ProbeResult | None:
    """The control that tells the most: an HRR, else a protocol_version alert, else the last."""
    for probe in controls:
        if probe.is_hrr:
            return probe
    for probe in controls:
        if probe.outcome == ProbeOutcome.ALERT and probe.alert == NO_TLS13_ALERT:
            return probe
    return controls[-1] if controls else None


# --------------------------------------------------------------------------- orchestration
@dataclass
class _Collected:
    results: dict[str, ProbeResult] = field(default_factory=dict)
    connected: bool = False


def _run_many(
    target: ResolvedTarget,
    specs: Sequence[ProbeSpec],
    options: ScanOptions,
    gate: ConnectionGate,
    into: _Collected,
) -> None:
    if not specs:
        return
    with ThreadPoolExecutor(
        max_workers=min(gate.max_parallel, len(specs)), thread_name_prefix="pqcheckup-tls"
    ) as pool:
        futures = {
            spec.name: pool.submit(_run_with_retry, target, spec, options, gate) for spec in specs
        }
        for name, future in futures.items():
            try:
                attempt = future.result()
            except Exception as exc:  # defensive: a bug in one probe must not kill the scan
                attempt = _Attempt(
                    ProbeResult(name=name, outcome=ProbeOutcome.ERROR, detail=repr(exc)[:200]),
                    False,
                )
            into.results[name] = attempt.result
            into.connected = into.connected or attempt.connected


def probe_tls(
    target: ResolvedTarget,
    options: ScanOptions,
    *,
    gate: ConnectionGate | None = None,
    progress: ProgressFn | None = None,
    mlkem_ok: Callable[[], bool] = mlkem_available,
) -> TlsResult:
    """Run probes 1-15 against ``target`` and classify. Never raises on network errors."""
    if gate is None:
        gate = ConnectionGate(
            options.max_parallel, deadline=time.monotonic() + options.endpoint_budget_s
        )
    say = progress or (lambda _msg: None)
    errors: list[str] = []
    collected = _Collected()

    # Phase 1: control probes.
    say("tls: control probe")
    first = _run_with_retry(target, control_spec(constants.CONTROL_GROUPS[0]), options, gate)
    controls = [first.result]
    collected.connected = first.connected
    if first.connected and not first.result.is_hrr:
        second = _run_with_retry(target, control_spec(constants.CONTROL_GROUPS[1]), options, gate)
        controls.append(second.result)
        collected.connected = collected.connected or second.connected
    control = _pick_control(controls)

    if not collected.connected:
        detail = first.result.detail or first.result.outcome.value
        if first.result.outcome == ProbeOutcome.SKIPPED:
            errors.append("endpoint time budget spent before the first TLS probe")
        else:
            errors.append(
                f"could not open a TCP connection to {target.ip}:{target.port} ({detail})"
            )
        return _assemble(
            reachable=False,
            control=control,
            group_probes={},
            legacy={},
            preference=None,
            realistic=None,
            realistic_status="skipped:no-tls13",
            errors=errors,
        )

    tls13_by_control = control is not None and control.is_hrr
    groups_eligible = tls13_by_control or all(
        c.outcome == ProbeOutcome.ALERT and c.alert in constants.GROUP_REJECT_ALERTS
        for c in controls
    )
    realistic_wanted = options.realistic_probe and mlkem_ok()

    # Phase 2: versions, PQ groups and (when TLS 1.3 is confirmed) preference + realistic.
    say("tls: version and group probes")
    group_specs = [group_spec(code) for code in constants.PQ_PROBE_GROUPS]
    legacy_specs = [_legacy_spec(name, version) for name, version in VERSION_PROBES]
    if tls13_by_control:
        extra = [PREFERENCE_SPEC] + ([REALISTIC_SPEC] if realistic_wanted else [])
        _run_many(target, [*group_specs, *extra, *legacy_specs], options, gate, collected)
    else:
        # Versions first: a plain TLS 1.2 answer WITHOUT the RFC 8446 downgrade sentinel proves
        # the server has no TLS 1.3, so the eight PQ group probes would be wasted connections.
        _run_many(target, legacy_specs, options, gate, collected)
        tls12 = collected.results.get("version:tls1.2")
        plain_tls12 = (
            tls12 is not None
            and version_support(tls12, TLS12) is True
            and not tls12.downgrade_sentinel
        )
        if groups_eligible and not plain_tls12:
            _run_many(target, group_specs, options, gate, collected)

    group_probes = {
        code: collected.results[group_spec(code).name]
        for code in constants.PQ_PROBE_GROUPS
        if group_spec(code).name in collected.results
    }
    tls13 = tls13_by_control or any(p.is_hrr for p in group_probes.values())

    # Phase 3: TLS 1.3 was confirmed only by a PQ group probe (server lacks both controls).
    if tls13 and not tls13_by_control:
        phase3 = [PREFERENCE_SPEC] + ([REALISTIC_SPEC] if realistic_wanted else [])
        _run_many(target, phase3, options, gate, collected)

    preference = collected.results.get(PREFERENCE_SPEC.name)
    realistic = collected.results.get(REALISTIC_SPEC.name)
    if not tls13:
        realistic_status = "skipped:no-tls13"
    elif not options.realistic_probe:
        realistic_status = "skipped:disabled"
    elif not realistic_wanted:
        realistic_status = "skipped:mlkem-unavailable"
    elif realistic is None or realistic.outcome == ProbeOutcome.SKIPPED:
        realistic_status = "skipped:budget"
    elif realistic.outcome in (ProbeOutcome.SERVER_HELLO, ProbeOutcome.HRR):
        realistic_status = "ok"
    else:
        realistic_status = "failed"

    if (
        realistic is not None
        and realistic_status == "ok"
        and not realistic.is_hrr
        and (
            realistic.selected_group == X25519MLKEM768
            and realistic.server_share_len != X25519MLKEM768_SERVER_SHARE_LEN
        )
    ):
        errors.append(
            f"realistic probe: X25519MLKEM768 server share is {realistic.server_share_len} "
            f"bytes, expected {X25519MLKEM768_SERVER_SHARE_LEN}"
        )
    if realistic_status == "failed" and realistic is not None:
        errors.append(
            "a full-size post-quantum ClientHello (about 1.4 KB) failed "
            f"({realistic.outcome.value}: {realistic.detail or 'no detail'}) although small "
            "ClientHellos work; some servers and middleboxes break on large hellos"
        )
    if not tls13 and control is not None and control.outcome in RETRYABLE:
        errors.append(
            "control probes got no usable TLS answer "
            f"({', '.join(group_name(g) for g in constants.CONTROL_GROUPS[: len(controls)])}: "
            f"{control.outcome.value}); a firewall or middlebox may be dropping unfamiliar "
            "ClientHellos"
        )
    unclear = [
        group_name(code)
        for code, probe in group_probes.items()
        if group_kind(code) == "pq_standard"
        and _group_support(code, probe, tls13) == GroupSupport.INCONCLUSIVE
    ]
    if tls13 and unclear:
        errors.append(
            "no clear answer for post-quantum group(s) " + ", ".join(unclear) + " after a retry"
        )
    skipped = [p.name for p in collected.results.values() if p.outcome == ProbeOutcome.SKIPPED]
    if skipped:
        errors.append(f"endpoint time budget spent; skipped: {', '.join(skipped)}")

    legacy = {
        name: collected.results[name] for name, _ in VERSION_PROBES if name in collected.results
    }
    return _assemble(
        reachable=True,
        control=control,
        group_probes=group_probes,
        legacy=legacy,
        preference=preference,
        realistic=realistic,
        realistic_status=realistic_status,
        errors=errors,
    )


def _assemble(
    *,
    reachable: bool,
    control: ProbeResult | None,
    group_probes: dict[int, ProbeResult],
    legacy: dict[str, ProbeResult],
    preference: ProbeResult | None,
    realistic: ProbeResult | None,
    realistic_status: str,
    errors: list[str],
) -> TlsResult:
    tls13 = bool(control is not None and control.is_hrr) or any(
        p.is_hrr for p in group_probes.values()
    )
    groups: list[GroupResult] = []
    for code in constants.PQ_PROBE_GROUPS:
        probe = group_probes.get(code)
        groups.append(
            GroupResult(
                code=code,
                name=group_name(code),
                kind=group_kind(code),
                support=_group_support(code, probe, tls13),
                probe=probe,
            )
        )
    versions = TlsVersions(
        tls1_0=version_support(legacy.get("version:tls1.0"), TLS10),
        tls1_1=version_support(legacy.get("version:tls1.1"), TLS11),
        tls1_2=version_support(legacy.get("version:tls1.2"), TLS12),
    )
    tls = TlsResult(
        reachable=reachable,
        kex_status=KexStatus.INCONCLUSIVE,
        versions=versions,
        control=control,
        groups=groups,
        preference=preference,
        realistic=realistic,
        realistic_status=realistic_status,
        legacy_probes=[legacy[name] for name, _ in VERSION_PROBES if name in legacy],
        errors=errors,
    )
    preferred = preferred_group_of(tls)
    tls.preferred_group = preferred
    tls.preferred_group_name = group_name(preferred) if preferred is not None else None
    tls.kex_status = classify_kex_status(tls)
    if tls13:
        versions.tls1_3 = True
    elif tls.kex_status == KexStatus.NO_TLS13:
        versions.tls1_3 = False
    return tls
