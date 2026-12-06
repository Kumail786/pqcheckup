"""Endpoint findings (IMPLEMENTATION_PLAN.md §7.2). Owner: workstream C.

``findings_for_endpoint(ep, kb)`` turns one :class:`EndpointResult` into findings. Every finding
uses ``target = "host:port"`` of the endpoint (SSH findings too, so SSH caps apply to that
endpoint's grade), context ENDPOINT and confidence high unless the §7.2 table says otherwise.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from pqcheckup import constants
from pqcheckup.knowledge import Knowledge
from pqcheckup.models import (
    Category,
    CertInfo,
    CertResult,
    Confidence,
    Context,
    EndpointResult,
    Finding,
    GroupSupport,
    KexStatus,
    PlatformMatch,
    ProbeOutcome,
    Severity,
    SshResult,
    TlsResult,
    group_name,
    make_finding_id,
)
from pqcheckup.report import copy
from pqcheckup.risk.remediation_select import select

__all__ = ["ENDPOINT_RULE_IDS", "findings_for_endpoint", "ssh_platforms"]

ENDPOINT_RULE_IDS: tuple[str, ...] = (
    "TLS-PQ-OK",
    "TLS-PQ-NOT-PREFERRED",
    "TLS-PQ-OBSOLETE-ONLY",
    "TLS-PQ-OBSOLETE-OFFERED",
    "TLS-KEX-CLASSICAL",
    "TLS-NO-TLS13",
    "TLS-LEGACY-VERSION",
    "TLS-PQ-LARGE-HELLO-FAIL",
    "TLS-CDN-ORIGIN-LEG",
    "TLS-H3-ADVERTISED",
    "TLS-H3-PQ-ONLY",
    "TLS-H3-CLASSICAL",
    "TLS-INCONCLUSIVE",
    "TLS-UNREACHABLE",
    "CERT-QV-SIG",
    "CERT-PQ",
    "CERT-WEAK",
    "CERT-EXPIRED",
    "CERT-NOT-YET-VALID",
    "CERT-UNTRUSTED",
    "CERT-NAME-MISMATCH",
    "CERT-EXPIRING-SOON",
    "SSH-PQ-OK",
    "SSH-UNREACHABLE",
    "SSH-KEX-CLASSICAL",
    "SSH-KEX-WEAK",
    "SSH-KEX-SHA1",
    "SSH-HOSTKEY-DSS",
    "SSH-HOSTKEY-SHA1",
    "SSH-HOSTKEY-QV",
    "SSH-MACOS-CLIENT-CLASSICAL",
)

PQ_CERT_ALGORITHMS = frozenset(
    {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA", "Composite-ML-DSA"}
)
EXPIRING_SOON_DAYS = 14
_OK_OUTCOMES = frozenset({ProbeOutcome.HRR, ProbeOutcome.SERVER_HELLO})
_CDN_LAYERS = frozenset({"cdn", "load_balancer"})


class _Builder:
    def __init__(self, ep: EndpointResult, kb: Knowledge) -> None:
        self.ep = ep
        self.kb = kb
        self.target = f"{ep.host}:{ep.port}"
        self.platforms: list[PlatformMatch] = [*ep.platforms, *ssh_platforms(ep)]
        self.out: list[Finding] = []

    def add(
        self,
        rule_id: str,
        category: Category,
        severity: Severity,
        message: str,
        *,
        confidence: Confidence = Confidence.HIGH,
        algorithm: str | None = None,
        evidence: Mapping[str, str] | None = None,
        evidence_key: str = "",
        remediation_platforms: Sequence[PlatformMatch] | None = None,
    ) -> None:
        if algorithm is not None and algorithm not in constants.ALGORITHM_IDS:
            algorithm = "UNKNOWN-ASYM" if category.startswith("QV") else None
        rems: list[str] = []
        if category != Category.PQ:
            plats = self.platforms if remediation_platforms is None else remediation_platforms
            rems = select(rule_id, plats, self.kb)
        self.out.append(
            Finding(
                id=make_finding_id(rule_id, self.target, evidence_key=evidence_key),
                rule_id=rule_id,
                title=copy.title(rule_id),
                category=category,
                severity=severity,
                confidence=confidence,
                context=Context.ENDPOINT,
                target=self.target,
                algorithm=algorithm,
                message=message,
                evidence={k: v[:256] for k, v in (evidence or {}).items()},
                remediation_ids=rems,
            )
        )


def ssh_platforms(ep: EndpointResult) -> list[PlatformMatch]:
    """Platforms implied by the SSH banner when the fingerprint rules did not add them."""
    ssh = ep.ssh
    if ssh is None or not ssh.software:
        return []
    known = {p.key for p in ep.platforms}
    soft = ssh.software.lower()
    for key in ("openssh", "dropbear"):
        if key in soft and key not in known:
            return [
                PlatformMatch(
                    key=key,
                    name=ssh.software,
                    layer="ssh_server",
                    version=ssh.software_version,
                    evidence=(ssh.banner or ssh.software)[:256],
                    confidence=Confidence.HIGH,
                )
            ]
    return []


def _group_alg(kb: Knowledge, code: int | None) -> str | None:
    if code is None:
        return None
    alg = kb.algorithm_for_group(code)
    return alg.id if alg else None


def _chosen_group(tls: TlsResult) -> tuple[int | None, str | None]:
    if tls.preferred_group is not None:
        return tls.preferred_group, tls.preferred_group_name or group_name(tls.preferred_group)
    control = tls.control
    if control is not None and control.selected_group is not None:
        return control.selected_group, group_name(control.selected_group)
    return None, None


def _tls_findings(b: _Builder, tls: TlsResult | None) -> None:
    ep, kb = b.ep, b.kb
    if tls is None or not tls.reachable or tls.kex_status == KexStatus.UNREACHABLE:
        b.add(
            "TLS-UNREACHABLE",
            Category.HYGIENE,
            Severity.INFO,
            copy.msg_unreachable(ep.host, ep.port),
            evidence={"error": ep.error or "; ".join(tls.errors if tls else [])},
        )
        return

    st = tls.kex_status
    supported = [g for g in tls.groups if g.support == GroupSupport.SUPPORTED]
    pq_std = [g for g in supported if g.kind == "pq_standard"]
    obsolete = [g for g in supported if g.kind == "pq_obsolete"]
    code, name = _chosen_group(tls)
    ev = {"kex_status": str(st), "preferred_group": name or ""}

    if st == KexStatus.PQ_DEFAULT:
        group = name or (pq_std[0].name if pq_std else "X25519MLKEM768")
        b.add(
            "TLS-PQ-OK",
            Category.PQ,
            Severity.INFO,
            copy.pq_default_message(ep.host, group),
            algorithm=_group_alg(kb, code),
            evidence=ev,
        )
    elif st == KexStatus.PQ_SUPPORTED_NOT_PREFERRED:
        pq_name = pq_std[0].name if pq_std else "X25519MLKEM768"
        b.add(
            "TLS-PQ-NOT-PREFERRED",
            Category.QV_KEX,
            Severity.MEDIUM,
            copy.msg_pq_not_preferred(ep.host, pq_name, name),
            algorithm=_group_alg(kb, code),
            evidence={**ev, "pq_groups": ",".join(g.name for g in pq_std)},
        )
    elif st == KexStatus.PQ_OBSOLETE_ONLY:
        b.add(
            "TLS-PQ-OBSOLETE-ONLY",
            Category.QV_KEX,
            Severity.MEDIUM,
            copy.msg_obsolete_only(ep.host, [g.name for g in obsolete] or ["Kyber"]),
            algorithm="Kyber-prestandard",
            evidence={**ev, "obsolete_groups": ",".join(g.name for g in obsolete)},
        )
    elif st == KexStatus.CLASSICAL_ONLY:
        b.add(
            "TLS-KEX-CLASSICAL",
            Category.QV_KEX,
            Severity.HIGH,
            copy.classical_only_message(ep.host, name or "classical algorithms"),
            algorithm=_group_alg(kb, code) or "ECDH",
            evidence=ev,
        )
    elif st == KexStatus.NO_TLS13:
        alert = tls.control.alert if tls.control else None
        b.add(
            "TLS-NO-TLS13",
            Category.QV_KEX,
            Severity.HIGH,
            copy.no_tls13_message(ep.host),
            evidence={**ev, "control_alert": "" if alert is None else str(alert)},
        )
    elif st == KexStatus.INCONCLUSIVE:
        outcome = tls.control.outcome if tls.control else None
        b.add(
            "TLS-INCONCLUSIVE",
            Category.HYGIENE,
            Severity.INFO,
            copy.msg_inconclusive(ep.host),
            evidence={"control": str(outcome or ""), "errors": "; ".join(tls.errors)},
        )

    _http3_findings(b, st)

    if obsolete and pq_std:
        b.add(
            "TLS-PQ-OBSOLETE-OFFERED",
            Category.HYGIENE,
            Severity.INFO,
            copy.msg_obsolete_offered(ep.host, [g.name for g in obsolete]),
            algorithm="Kyber-prestandard",
            evidence={"obsolete_groups": ",".join(g.name for g in obsolete)},
        )

    legacy = [
        label
        for label, on in (("TLS 1.0", tls.versions.tls1_0), ("TLS 1.1", tls.versions.tls1_1))
        if on
    ]
    if legacy:
        b.add(
            "TLS-LEGACY-VERSION",
            Category.WEAK,
            Severity.HIGH,
            copy.msg_legacy_versions(ep.host, legacy),
            algorithm="TLS1.0" if tls.versions.tls1_0 else "TLS1.1",
            evidence={"versions": ",".join(legacy)},
        )

    control_ok = tls.control is not None and tls.control.outcome in _OK_OUTCOMES
    if tls.realistic_status == "failed" and control_ok:
        detail = tls.realistic.outcome if tls.realistic else ""
        b.add(
            "TLS-PQ-LARGE-HELLO-FAIL",
            Category.HYGIENE,
            Severity.MEDIUM,
            copy.msg_large_hello(ep.host),
            confidence=Confidence.MEDIUM,
            evidence={"realistic": str(detail)},
        )

    for p in detected_edge_platforms(ep.platforms):
        b.add(
            "TLS-CDN-ORIGIN-LEG",
            Category.HYGIENE,
            Severity.INFO,
            copy.msg_origin_leg(p.name),
            evidence={"platform": p.key, "evidence": p.evidence},
            evidence_key=p.key,
            remediation_platforms=[p],
        )


_H3_NOTE_STATUSES = frozenset(
    {KexStatus.NO_TLS13, KexStatus.CLASSICAL_ONLY, KexStatus.PQ_OBSOLETE_ONLY}
)


def _http3_findings(b: _Builder, st: KexStatus) -> None:
    """HTTP/3 notes. Informational only: the grade and its caps use the TCP result.

    * Tested, post-quantum, TCP not post-quantum for browsers -> TLS-H3-PQ-ONLY.
    * Tested, browsers get classical over HTTP/3 (TCP graded) -> TLS-H3-CLASSICAL.
    * Offered but not tested (or the test failed), TCP not post-quantum -> TLS-H3-ADVERTISED.
    """
    ep, kb = b.ep, b.kb
    h3 = ep.http3
    alt_svc = (ep.http_headers or {}).get("alt-svc", "")[:120]
    if h3 is not None and h3.tested:
        evidence = {
            "alt-svc": alt_svc,
            "udp_port": str(h3.port),
            "http3_kex_status": str(h3.kex_status or ""),
            "http3_group": h3.preferred_group_name or "",
            "http3_pq_groups": ",".join(group_name(g) for g in h3.pq_groups),
        }
        if h3.kex_status == KexStatus.PQ_DEFAULT:
            if st in copy.TCP_NOT_PQ:
                b.add(
                    "TLS-H3-PQ-ONLY",
                    Category.PQ,
                    Severity.INFO,
                    copy.msg_h3_pq_only(ep.host, h3.preferred_group_name or "X25519MLKEM768"),
                    algorithm=_group_alg(kb, h3.preferred_group),
                    evidence=evidence,
                )
            return
        if st in copy.TCP_NOT_PQ or st == KexStatus.PQ_DEFAULT:
            b.add(
                "TLS-H3-CLASSICAL",
                Category.HYGIENE,
                Severity.INFO,
                copy.msg_h3_classical(
                    ep.host, h3.preferred_group_name, tcp_pq=st == KexStatus.PQ_DEFAULT
                ),
                algorithm=_group_alg(kb, h3.preferred_group) or "ECDH",
                evidence=evidence,
            )
        return
    if st in _H3_NOTE_STATUSES and (h3 is not None or advertises_http3(ep.http_headers)):
        evidence = {"alt-svc": alt_svc}
        if h3 is not None:
            evidence["http3_error"] = h3.error or ""
        b.add(
            "TLS-H3-ADVERTISED",
            Category.HYGIENE,
            Severity.INFO,
            copy.msg_h3_advertised(ep.host, copy.http3_problem(h3) if h3 is not None else None),
            confidence=Confidence.MEDIUM,
            evidence=evidence,
        )


def advertises_http3(headers: Mapping[str, str] | None) -> bool:
    """True when an Alt-Svc header offers HTTP/3 (``h3=":443"``).

    HTTP/3 runs over QUIC and always uses TLS 1.3, so browsers that switch to it can get
    different (often post-quantum) key exchange than the TCP connection we test.
    """
    alt = (headers or {}).get("alt-svc", "")
    return any(part.strip().lower().startswith("h3=") for part in alt.split(","))


def detected_edge_platforms(platforms: Sequence[PlatformMatch]) -> list[PlatformMatch]:
    seen: set[str] = set()
    out: list[PlatformMatch] = []
    for p in platforms:
        if p.layer in _CDN_LAYERS and p.key not in seen:
            seen.add(p.key)
            out.append(p)
    return out


def _is_root(c: CertInfo) -> bool:
    return c.self_signed and c.is_ca


def _weak_problems(c: CertInfo) -> list[str]:
    problems: list[str] = []
    if c.key_algorithm == "RSA" and c.key_size is not None and c.key_size < 2048:
        problems.append(f"an RSA-{c.key_size} key")
    if c.key_algorithm == "DSA":
        problems.append("a DSA key")
    if c.signature_hash in ("MD5", "SHA-1"):
        problems.append(f"a {c.signature_hash} signature")
    return problems


def _cert_findings(b: _Builder, cert: CertResult | None) -> None:
    if cert is None or not cert.chain:
        return
    ep = b.ep
    leaf = min(cert.chain, key=lambda c: c.position)
    fp = {"sha256_fingerprint": leaf.sha256_fingerprint}

    if leaf.key_algorithm in PQ_CERT_ALGORITHMS:
        b.add(
            "CERT-PQ",
            Category.PQ,
            Severity.INFO,
            copy.msg_cert_pq(ep.host, leaf.key_algorithm),
            algorithm=leaf.key_algorithm,
            evidence=fp,
        )
    elif not _weak_problems(leaf):  # a weak leaf gets CERT-WEAK ("replace it"), not "nothing to do"
        b.add(
            "CERT-QV-SIG",
            Category.QV_SIG,
            Severity.LOW,
            copy.certificate_message(copy.cert_alg_text(leaf)),
            algorithm=leaf.key_algorithm,
            evidence={**fp, "key": copy.cert_alg_text(leaf)},
        )

    for c in sorted(cert.chain, key=lambda c: c.position):
        # A trust anchor's own key is not checked, but a self-signed CA:TRUE *leaf* is (review #4).
        problems = [] if (c.position > 0 and _is_root(c)) else _weak_problems(c)
        if not problems:
            continue
        weak_key = not problems[0].endswith("signature")
        b.add(
            "CERT-WEAK",
            Category.WEAK,
            Severity.CRITICAL,
            copy.msg_cert_weak(f"at chain position {c.position} ({c.subject})", problems),
            algorithm=c.key_algorithm if weak_key else c.signature_hash,
            evidence={
                "position": str(c.position),
                "subject": c.subject,
                "key": copy.cert_alg_text(c),
                "signature": c.signature_algorithm,
                "sha256_fingerprint": c.sha256_fingerprint,
            },
            evidence_key=c.sha256_fingerprint[:16],
        )

    expired = leaf.days_remaining < 0
    not_yet = bool(leaf.not_before) and leaf.not_before > ep.scanned_at
    if expired:
        b.add(
            "CERT-EXPIRED",
            Category.HYGIENE,
            Severity.HIGH,
            copy.msg_cert_expired(ep.host, leaf.not_after),
            evidence={**fp, "not_after": leaf.not_after},
        )
    elif 0 <= leaf.days_remaining <= EXPIRING_SOON_DAYS:
        b.add(
            "CERT-EXPIRING-SOON",
            Category.HYGIENE,
            Severity.MEDIUM,
            copy.msg_cert_expiring(ep.host, leaf.not_after, leaf.days_remaining),
            evidence={**fp, "not_after": leaf.not_after},
        )
    if not_yet:
        b.add(
            "CERT-NOT-YET-VALID",
            Category.HYGIENE,
            Severity.HIGH,
            copy.msg_cert_not_yet_valid(ep.host, leaf.not_before),
            evidence={**fp, "not_before": leaf.not_before},
        )
    if cert.hostname_match is False:
        b.add(
            "CERT-NAME-MISMATCH",
            Category.HYGIENE,
            Severity.HIGH,
            copy.msg_cert_name_mismatch(ep.host),
            evidence={**fp, "san_dns": ",".join(leaf.san_dns)},
        )
    elif cert.trusted is False and not expired and not not_yet:
        b.add(
            "CERT-UNTRUSTED",
            Category.HYGIENE,
            Severity.HIGH,
            copy.msg_cert_untrusted(ep.host),
            evidence={**fp, "verify_error": cert.verify_error or ""},
        )


def _ssh_hostkey_alg(names: Sequence[str]) -> str | None:
    for n in names:
        if "ed25519" in n:
            return "Ed25519"
        if n.startswith("ecdsa"):
            return "ECDSA"
        if "rsa" in n:
            return "RSA"
        if n == "ssh-dss":
            return "DSA"
    return None


def _ssh_findings(b: _Builder, ssh: SshResult | None) -> None:
    if ssh is None:
        return
    ep = b.ep
    key = f"ssh:{ssh.port}"
    if not ssh.reachable:
        b.add(
            "SSH-UNREACHABLE",
            Category.HYGIENE,
            Severity.INFO,
            copy.msg_ssh_unreachable(ep.host, ssh.port),
            evidence={"port": str(ssh.port), "error": ssh.error or ""},
            evidence_key=key,
        )
        return
    kex = [k for k in ssh.kex_algorithms if k not in constants.SSH_PSEUDO_KEX]
    ev = {"port": str(ssh.port), "kex_algorithms": ",".join(kex), "banner": ssh.banner or ""}
    pq = [k for k in kex if k in constants.SSH_PQ_KEX] or list(ssh.pq_kex)
    if pq:
        b.add(
            "SSH-PQ-OK",
            Category.PQ,
            Severity.INFO,
            copy.msg_ssh_pq_ok(ep.host, pq, ssh.pq_kex_first),
            algorithm="ML-KEM-768" if pq[0].startswith("mlkem768") else None,
            evidence=ev,
            evidence_key=key,
        )
    else:
        alg = "X25519" if any("curve25519" in k for k in kex) else "ECDH"
        b.add(
            "SSH-KEX-CLASSICAL",
            Category.QV_KEX,
            Severity.HIGH,
            copy.msg_ssh_classical(ep.host),
            algorithm=alg,
            evidence=ev,
            evidence_key=key,
        )
    offered = set(kex) | set(ssh.weak_kex)
    weak_high = sorted(offered & constants.SSH_WEAK_KEX_HIGH)
    if weak_high:
        b.add(
            "SSH-KEX-WEAK",
            Category.WEAK,
            Severity.HIGH,
            copy.msg_ssh_kex_weak(weak_high),
            algorithm="DH",
            evidence={**ev, "weak": ",".join(weak_high)},
            evidence_key=key,
        )
    weak_med = sorted(offered & constants.SSH_WEAK_KEX_MEDIUM)
    if weak_med:
        b.add(
            "SSH-KEX-SHA1",
            Category.WEAK,
            Severity.MEDIUM,
            copy.msg_ssh_kex_sha1(weak_med),
            algorithm="SHA-1",
            evidence={**ev, "weak": ",".join(weak_med)},
            evidence_key=key,
        )
    hostkeys = list(ssh.host_key_algorithms)
    hk_ev = {"port": str(ssh.port), "host_key_algorithms": ",".join(hostkeys)}
    if set(hostkeys) & constants.SSH_WEAK_HOSTKEY_HIGH:
        b.add(
            "SSH-HOSTKEY-DSS",
            Category.WEAK,
            Severity.HIGH,
            copy.msg_ssh_dss(),
            algorithm="DSA",
            evidence=hk_ev,
            evidence_key=key,
        )
    if set(hostkeys) & constants.SSH_WEAK_HOSTKEY_MEDIUM:
        b.add(
            "SSH-HOSTKEY-SHA1",
            Category.WEAK,
            Severity.MEDIUM,
            copy.msg_ssh_rsa_sha1(),
            algorithm="SHA-1",
            evidence=hk_ev,
            evidence_key=key,
        )
    if hostkeys and not any(h.startswith(constants.SSH_PQ_HOSTKEY_PREFIX) for h in hostkeys):
        b.add(
            "SSH-HOSTKEY-QV",
            Category.QV_SIG,
            Severity.LOW,
            copy.msg_ssh_hostkey_qv(),
            algorithm=_ssh_hostkey_alg(hostkeys),
            evidence=hk_ev,
            evidence_key=key,
        )
    if pq and "ecdh-sha2-nistp256" in kex:
        b.add(
            "SSH-MACOS-CLIENT-CLASSICAL",
            Category.QV_KEX,
            Severity.LOW,
            copy.msg_ssh_macos(),
            confidence=Confidence.MEDIUM,
            algorithm="ECDH",
            evidence=ev,
            evidence_key=key,
        )


def findings_for_endpoint(ep: EndpointResult, kb: Knowledge) -> list[Finding]:
    """All findings for one endpoint, in rule order (unsorted, unscored)."""
    b = _Builder(ep, kb)
    _tls_findings(b, ep.tls)
    _cert_findings(b, ep.cert)
    _ssh_findings(b, ep.ssh)
    return b.out
