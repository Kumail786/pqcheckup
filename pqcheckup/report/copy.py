"""Plain-language copy for every report surface (PLAN.md §7.2-§7.3). Owner: workstream C.

Rules enforced by tests/report/test_copy.py:
* sentences of 20 words or fewer; no "quantum-safe"; never claim to be "compliant";
* absolute dates with days left; secondary sources are marked "(reported)";
* certificates: "Nothing to change today"; every instruction carries its verification label.

This module must not import :mod:`pqcheckup.risk` (grading imports it).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import date

from pqcheckup.models import (
    CertInfo,
    EndpointResult,
    GradeCap,
    Http3Result,
    KexStatus,
    ProbeOutcome,
    Report,
    group_name,
)

# --------------------------------------------------------------------------- dates


def fmt_date(value: date | str) -> str:
    """``2026-12-31`` -> ``31 Dec 2026``."""
    d = date.fromisoformat(value[:10]) if isinstance(value, str) else value
    return f"{d.day} {d.strftime('%b %Y')}"


def days_left_text(days: int) -> str:
    if days > 1:
        return f"{days} days left"
    if days == 1:
        return "1 day left"
    if days == 0:
        return "due today"
    return "already in force"


def deadline_when(date_iso: str, days: int, date_text: str = "") -> str:
    """``31 Dec 2026, 25 days left`` or ``In force since 31 Mar 2025``."""
    shown = fmt_date(date_iso)
    if days < 0:
        if date_text.lower().startswith("issued"):
            # Advisories without a deadline carry their own wording ("issued 2 Dec 2026; ...").
            return date_text[:1].upper() + date_text[1:]
        return f"In force since {shown}"
    suffix = f" ({date_text})" if date_text else ""
    return f"{shown}{suffix}, {days_left_text(days)}"


# --------------------------------------------------------------------------- labels

VERIFIED_PREFIX = "Verified against official documentation"
CONFIRM_LABEL = "Confirm in official docs before applying"
REPORTED_LABEL = "(reported)"
INVENTORY_NOTE = (
    "This inventory supports your PCI DSS 12.3.3 and SAMA inventory work; this is not a "
    "certification."
)


def verification_label(verification: str, reviewed: str | date) -> str:
    """Label shown next to every instruction (PLAN §7.1 item 3)."""
    if verification == "V":
        return f"{VERIFIED_PREFIX} (reviewed {fmt_date(reviewed)})"
    return CONFIRM_LABEL


def snippet_label(config_verification: str | None, reviewed: str | date) -> str:
    if config_verification == "V":
        return f"Snippet quoted from official documentation (reviewed {fmt_date(reviewed)})"
    return f"Snippet assembled by Post-Quantum Checkup. {CONFIRM_LABEL}."


EFFORT_LABELS: Mapping[str, str] = {
    "config": "Config change",
    "provider": "Provider setting",
    "upgrade": "Upgrade",
    "replace": "Replace",
}


LAYER_LABELS: Mapping[str, str] = {
    "cdn": "CDN",
    "load_balancer": "load balancer",
    "web_server": "web server",
    "tls_library": "TLS library",
    "os": "operating system",
    "ssh_server": "SSH server",
    "hosting": "hosting",
}


def layer_label(layer: str) -> str:
    return LAYER_LABELS.get(layer, layer.replace("_", " "))


def effort_label(effort: str) -> str:
    return EFFORT_LABELS.get(effort, effort.capitalize())


# --------------------------------------------------------------------------- why it matters

WHY_IT_MATTERS: Mapping[str, str] = {
    "QV-KEX": (
        "Someone recording this traffic today could decrypt it once a large quantum computer "
        "exists."
    ),
    "QV-SIG": (
        "Signatures cannot be recorded now and broken later. You have time, but you need a plan."
    ),
    "QV-UNK": (
        "This public-key cryptography will need replacing. Data it protects may be readable "
        "once a large quantum computer exists."
    ),
    "WEAK": "This is weak today, without any quantum computer. Fix it first.",
    "SECRET": "Anyone who can read the repository can copy this key and pretend to be you.",
    "HYGIENE": "This does not change your post-quantum readiness, but it can break connections.",
    "SYM": "Symmetric ciphers stay strong against quantum computers at 128 bits or more.",
    "PQ": "This is already post-quantum.",
}


RULE_WHY: Mapping[str, str] = {
    "TLS-CDN-ORIGIN-LEG": (
        "Traffic between the CDN and your server can be recorded too. That link needs "
        "post-quantum key exchange as well."
    ),
    "TLS-PQ-LARGE-HELLO-FAIL": (
        "Browsers send large post-quantum handshakes. If they are dropped, visitors may fail to "
        "connect or fall back."
    ),
    "SSH-MACOS-CLIENT-CLASSICAL": (
        "Recorded SSH sessions from Macs could be decrypted once a large quantum computer exists."
    ),
}


def why_it_matters(category: str, rule_id: str = "") -> str:
    return RULE_WHY.get(rule_id) or WHY_IT_MATTERS.get(category, "")


# --------------------------------------------------------------------------- grades

GRADE_MEANINGS: Mapping[str, str] = {
    "A": "Post-quantum key exchange by default.",
    "B": "Post-quantum supported, with a gap to close.",
    "C": "Partly ready: a blocker or a serious gap.",
    "D": "Not ready: classical key exchange only, or weak SSH.",
    "F": "Broken today or no TLS 1.3.",
    "?": "Not graded.",
}

# The same grades for readers who are not engineers: the web pages lead with these, the report
# keeps the technical meanings above.
PLAIN_GRADE_MEANINGS: Mapping[str, str] = {
    "A": "Ready: visitors already get post-quantum encryption.",
    "B": "Almost ready: it works, with a gap to close.",
    "C": "Partly ready: something important blocks it.",
    "D": "Not ready: no post-quantum encryption yet, or weak SSH.",
    "F": "Problem today: security settings are outdated or broken.",
    "?": "Not graded: we could not get a clear answer.",
}

BASE_REASONS: Mapping[str, str] = {
    KexStatus.PQ_DEFAULT: "Base grade A: modern browsers get post-quantum key exchange by default.",
    KexStatus.PQ_SUPPORTED_NOT_PREFERRED: (
        "Base grade B: post-quantum key exchange works, but the server does not prefer it."
    ),
    KexStatus.PQ_OBSOLETE_ONLY: (
        "Base grade C: only a pre-standard draft of post-quantum key exchange is offered."
    ),
    KexStatus.CLASSICAL_ONLY: "Base grade D: TLS 1.3 works, but key exchange is classical only.",
    KexStatus.NO_TLS13: ("Base grade F: no TLS 1.3, so post-quantum key exchange is not possible."),
}

CAP_REASONS: Mapping[str, str] = {
    "CAP-LEGACY-TLS": "TLS 1.0 or TLS 1.1 is still accepted, so the grade is at most B.",
    "CAP-LARGE-HELLO": (
        "A browser-like post-quantum handshake failed while a classical one worked. "
        "The grade is at most C."
    ),
    "CAP-CERT-INVALID": (
        "The certificate is expired, not yet valid, untrusted or for another name. "
        "The grade is at most C."
    ),
    "CAP-SSH-NO-PQ": (
        "The SSH server offers no post-quantum key exchange, so the grade is at most C."
    ),
    "CAP-SSH-WEAK": (
        "The SSH server offers broken SHA-1 key exchange or a DSA host key. The grade is at most D."
    ),
    "CAP-CERT-BROKEN": (
        "A certificate in the chain uses a weak key or an MD5 or SHA-1 signature. The grade is F."
    ),
}


def cap_reason(cap_id: str) -> str:
    return CAP_REASONS.get(cap_id, cap_id)


def grade_reasons(status: str, caps: Sequence[GradeCap]) -> list[str]:
    reasons = [BASE_REASONS.get(status, "")]
    reasons.extend(c.reason for c in caps)
    return [r for r in reasons if r]


def _probe_outcome_text(outcome: ProbeOutcome | None) -> str:
    return (
        {
            ProbeOutcome.TIMEOUT: "timed out",
            ProbeOutcome.RESET: "was reset by the server",
            ProbeOutcome.CLOSED: "was closed by the server",
            ProbeOutcome.MALFORMED: "got a reply we could not read",
            ProbeOutcome.ERROR: "failed with a network error",
            ProbeOutcome.ALERT: "was refused by the server",
            ProbeOutcome.SKIPPED: "was skipped",
        }.get(outcome, "did not give a clear answer")
        if outcome
        else "did not run"
    )


def not_graded_reason(status: str, ep: EndpointResult) -> str:
    """Why an endpoint has grade "?" (shown next to the badge)."""
    target = f"{ep.host}:{ep.port}"
    if status == KexStatus.INCONCLUSIVE:
        control = ep.tls.control if ep.tls else None
        what = _probe_outcome_text(control.outcome if control else None)
        return (
            f"Not graded: our first test connection to {target} {what}. "
            "Inconclusive does not mean no; scan again later."
        )
    return (
        f"Not graded: we could not connect to {target}. Check the name and port, then scan again."
    )


def target_verdict(ep: EndpointResult, grade: str, caps: Sequence[GradeCap]) -> str:
    """One-sentence verdict per target for the header (PLAN §7.1 item 1)."""
    status = ep.tls.kex_status if ep.tls else KexStatus.UNREACHABLE
    base = {
        KexStatus.PQ_DEFAULT: "Protected against harvest-now-decrypt-later for modern browsers.",
        KexStatus.PQ_SUPPORTED_NOT_PREFERRED: (
            "Post-quantum key exchange works but is not the server's first choice."
        ),
        KexStatus.PQ_OBSOLETE_ONLY: (
            "Only an outdated draft of post-quantum key exchange is offered."
        ),
        KexStatus.CLASSICAL_ONLY: "Classical key exchange only; recorded traffic is at risk later.",
        KexStatus.NO_TLS13: "No TLS 1.3, so post-quantum key exchange is not possible.",
        KexStatus.INCONCLUSIVE: "Not graded: the key-exchange test was inconclusive.",
        KexStatus.UNREACHABLE: "Not graded: we could not connect.",
    }[KexStatus(status)]
    base += _h3_verdict(ep, KexStatus(status))
    if caps and grade != "?":
        worst = caps[-1] if len(caps) == 1 else max(caps, key=lambda c: "ABCDF".index(c.grade))
        base += f" Grade limited: {_CAP_SHORT.get(worst.id, worst.id)}."
    return base


_H3_QUALIFIED = frozenset(
    {KexStatus.NO_TLS13, KexStatus.CLASSICAL_ONLY, KexStatus.PQ_OBSOLETE_ONLY}
)
# TCP results where browsers on the regular connection get classical key exchange.
TCP_NOT_PQ = _H3_QUALIFIED | {KexStatus.PQ_SUPPORTED_NOT_PREFERRED}


def _offers_h3(ep: EndpointResult) -> bool:
    alt = (ep.http_headers or {}).get("alt-svc", "")
    return any(part.strip().lower().startswith("h3=") for part in alt.split(","))


def _h3_verdict(ep: EndpointResult, status: KexStatus) -> str:
    """Extra verdict sentence about HTTP/3. The grade itself never uses HTTP/3."""
    h3 = ep.http3
    if h3 is not None and h3.tested:
        if h3.kex_status == KexStatus.PQ_DEFAULT:
            if status in TCP_NOT_PQ:
                return " Browsers using HTTP/3 already get post-quantum key exchange."
            return ""
        if status == KexStatus.PQ_DEFAULT:
            return " Browsers using HTTP/3 get classical key exchange."
        if status in TCP_NOT_PQ:
            return " HTTP/3 is classical too."
        return ""
    if status in _H3_QUALIFIED and (_offers_h3(ep) or h3 is not None):
        return " HTTP/3 is offered, so some browsers may see different results."
    return ""


_CAP_SHORT: Mapping[str, str] = {
    "CAP-LEGACY-TLS": "TLS 1.0/1.1 still accepted",
    "CAP-LARGE-HELLO": "large post-quantum handshakes fail",
    "CAP-CERT-INVALID": "certificate problem",
    "CAP-SSH-NO-PQ": "SSH has no post-quantum key exchange",
    "CAP-SSH-WEAK": "SSH offers broken algorithms",
    "CAP-CERT-BROKEN": "weak certificate in the chain",
}


# --------------------------------------------------------------------------- canonical phrases


def pq_default_message(host: str, group: str = "X25519MLKEM768") -> str:
    return (
        f"Modern browsers connecting to {host} already use post-quantum key exchange ({group}). "
        "Traffic recorded today stays protected against harvest-now-decrypt-later."
    )


def classical_only_message(host: str, group: str) -> str:
    return (
        f"{host} agrees encryption keys with {group} only. Someone recording this traffic today "
        "could decrypt it once a large quantum computer exists. This is called 'harvest now, "
        "decrypt later'."
    )


def no_tls13_message(host: str) -> str:
    return (
        f"{host} does not support TLS 1.3, the only version with post-quantum key exchange. "
        "US federal systems must support TLS 1.3 by 2 Jan 2030."
    )


def cert_alg_text(cert: CertInfo) -> str:
    if cert.key_algorithm == "RSA" and cert.key_size:
        return f"RSA-{cert.key_size}"
    if cert.key_algorithm == "ECDSA" and cert.curve:
        return f"ECDSA {cert.curve}"
    return cert.key_algorithm


def certificate_message(alg: str) -> str:
    return (
        f"Your certificate uses {alg}, like almost every public website. No browser-trusted "
        "post-quantum certificate exists yet. Nothing to change today; make sure renewal is "
        "automated."
    )


# --------------------------------------------------------------------------- finding titles

TITLES: Mapping[str, str] = {
    "TLS-PQ-OK": "Post-quantum key exchange is on by default",
    "TLS-PQ-NOT-PREFERRED": "Post-quantum key exchange is supported but not preferred",
    "TLS-PQ-OBSOLETE-ONLY": "Only a pre-standard post-quantum draft is offered",
    "TLS-PQ-OBSOLETE-OFFERED": "An outdated post-quantum draft is still offered",
    "TLS-KEX-CLASSICAL": "Key exchange is classical only",
    "TLS-NO-TLS13": "TLS 1.3 is not supported",
    "TLS-LEGACY-VERSION": "TLS 1.0 or TLS 1.1 is still accepted",
    "TLS-PQ-LARGE-HELLO-FAIL": "Large post-quantum handshakes fail",
    "TLS-CDN-ORIGIN-LEG": "A CDN or load balancer sits in front of your server",
    "TLS-H3-ADVERTISED": "HTTP/3 is offered; browsers may see different results",
    "TLS-H3-PQ-ONLY": "Only HTTP/3 gets post-quantum key exchange",
    "TLS-H3-CLASSICAL": "HTTP/3 uses classical key exchange",
    "TLS-INCONCLUSIVE": "The key-exchange test was inconclusive",
    "TLS-UNREACHABLE": "Could not connect over TLS",
    "CERT-QV-SIG": "Certificate uses a classical signature (nothing to change today)",
    "CERT-PQ": "Certificate uses a post-quantum signature",
    "CERT-WEAK": "Weak certificate in the chain",
    "CERT-EXPIRED": "Certificate has expired",
    "CERT-NOT-YET-VALID": "Certificate is not valid yet",
    "CERT-UNTRUSTED": "Certificate chain is not trusted",
    "CERT-NAME-MISMATCH": "Certificate is for a different name",
    "CERT-EXPIRING-SOON": "Certificate expires soon",
    "SSH-PQ-OK": "SSH offers post-quantum key exchange",
    "SSH-UNREACHABLE": "Could not connect over SSH",
    "SSH-KEX-CLASSICAL": "SSH offers no post-quantum key exchange",
    "SSH-KEX-WEAK": "SSH offers broken key exchange",
    "SSH-KEX-SHA1": "SSH offers SHA-1 key exchange",
    "SSH-HOSTKEY-DSS": "SSH offers a DSA host key",
    "SSH-HOSTKEY-SHA1": "SSH offers ssh-rsa (SHA-1) signatures",
    "SSH-HOSTKEY-QV": "SSH host keys use classical signatures",
    "SSH-MACOS-CLIENT-CLASSICAL": "Mac ssh clients may still pick classical key exchange",
}


def title(rule_id: str) -> str:
    return TITLES.get(rule_id, rule_id)


def _join(items: Sequence[str]) -> str:
    items = list(items)
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def msg_pq_not_preferred(host: str, pq_group: str, chosen: str | None) -> str:
    if chosen:
        return (
            f"{host} supports {pq_group}, but chose {chosen} when a client offered both. "
            f"Browsers then get classical key exchange. Make the server prefer {pq_group}."
        )
    return (
        f"{host} supports {pq_group}, but we could not confirm the server picks it. "
        f"Make the server prefer {pq_group}."
    )


def msg_obsolete_only(host: str, groups: Sequence[str]) -> str:
    return (
        f"{host} offers only {_join(groups)}, a pre-standard draft that browsers no longer send. "
        "Switch to the standard X25519MLKEM768."
    )


def msg_obsolete_offered(host: str, groups: Sequence[str]) -> str:
    return (
        f"{host} still offers {_join(groups)}, a pre-standard draft. It does no harm today. "
        "Remove it at your next update."
    )


def msg_legacy_versions(host: str, versions: Sequence[str]) -> str:
    return (
        f"{host} still accepts {_join(versions)}. These old versions are weak today, "
        "before any quantum computer. Turn them off."
    )


def msg_large_hello(host: str) -> str:
    return (
        f"A browser-like post-quantum handshake to {host} failed while a classical one worked. "
        "Something on the network path may drop large handshakes."
    )


def msg_origin_leg(platform: str) -> str:
    return (
        f"Visitors connect to {platform}, not directly to your server. "
        f"The link from {platform} to your server is separate, and this scan cannot see it."
    )


def msg_h3_advertised(host: str, problem: str | None = None) -> str:
    """HTTP/3 offered but not tested; ``problem`` says why when a test was attempted."""
    tried = f"We could not test HTTP/3: {problem}. " if problem else ""
    return (
        f"{host} also offers HTTP/3, which always uses TLS 1.3. {tried}"
        "Browsers that switch to HTTP/3 may already get post-quantum key exchange. "
        "We tested the regular connection. APIs, older apps and networks that block HTTP/3 "
        "still use it, so the fix still matters."
    )


def msg_h3_pq_only(host: str, group: str) -> str:
    return (
        f"Browsers using HTTP/3 already get post-quantum key exchange ({group}) from {host}. "
        "The regular connection does not. APIs, older apps and networks that block HTTP/3 "
        "still use it, so the fix still matters."
    )


def msg_h3_classical(host: str, group: str | None, tcp_pq: bool) -> str:
    what = f"{group}, a classical key exchange" if group else "classical key exchange only"
    if tcp_pq:
        return (
            f"{host} uses post-quantum key exchange on the regular connection, but not over "
            f"HTTP/3. Browsers that switch to HTTP/3 get {what}."
        )
    return f"We also tested HTTP/3 on {host}. Browsers using HTTP/3 get {what}, too."


def http3_problem(h3: Http3Result) -> str:
    """Why HTTP/3 could not be tested, in a few plain words (for finding messages)."""
    if h3.kex_status is None:
        return "it is offered on a host or port we do not test"
    if h3.kex_status == KexStatus.UNREACHABLE:
        return "it did not answer us over UDP"
    return "its answer was unclear"


def _h3_group(h3: Http3Result) -> str | None:
    if h3.preferred_group_name:
        return h3.preferred_group_name
    return group_name(h3.preferred_group) if h3.preferred_group is not None else None


def http3_summary(ep: EndpointResult) -> str:
    """The HTTP/3 paragraph of the endpoint section ("" when HTTP/3 is not offered)."""
    h3 = ep.http3
    if h3 is None:
        return "HTTP/3 is offered, but it was not tested in this scan." if _offers_h3(ep) else ""
    group = _h3_group(h3)
    pq = ", ".join(group_name(g) for g in h3.pq_groups)
    st = h3.kex_status
    note = " The grade uses the regular connection only."
    if st == KexStatus.PQ_DEFAULT:
        return (
            f"Browsers using HTTP/3 (UDP port {h3.port}) get {group}, a post-quantum key "
            f"exchange.{note}"
        )
    if st == KexStatus.PQ_SUPPORTED_NOT_PREFERRED:
        picks = f" but picks {group}" if group else " but did not pick it"
        return (
            f"HTTP/3 (UDP port {h3.port}) supports {pq},{picks} when a browser offers "
            f"X25519MLKEM768 and x25519.{note}"
        )
    if h3.tested:
        what = f"{group}, a classical key exchange" if group else "classical key exchange only"
        unclear = ""
        if st != KexStatus.CLASSICAL_ONLY:
            unclear = " We could not tell whether it supports post-quantum key exchange."
        return f"Browsers using HTTP/3 (UDP port {h3.port}) get {what}.{unclear}{note}"
    # The technical reason (h3.error) is in the raw probe log.
    if st is None:
        return f"We did not test HTTP/3: {http3_problem(h3)}."
    return f"We could not test HTTP/3 on UDP port {h3.port}: {http3_problem(h3)}."


def http3_short(ep: EndpointResult) -> str:
    """One-line HTTP/3 result for the terminal ("" when HTTP/3 is not offered)."""
    h3 = ep.http3
    if h3 is None:
        return "HTTP/3: offered, not tested" if _offers_h3(ep) else ""
    group = _h3_group(h3)
    if h3.kex_status == KexStatus.PQ_DEFAULT:
        return f"HTTP/3: post-quantum ({group})"
    if h3.kex_status == KexStatus.PQ_SUPPORTED_NOT_PREFERRED:
        pq = ", ".join(group_name(g) for g in h3.pq_groups)
        return f"HTTP/3: classical by default ({group or 'unknown'}); supports {pq}"
    if h3.tested:
        return f"HTTP/3: classical ({group or 'no post-quantum group'})"
    return f"HTTP/3: could not test: {h3.error or 'no clear answer'}"


def msg_inconclusive(host: str) -> str:
    return (
        f"We could not get a clear answer from {host}. Inconclusive does not mean no. "
        "Scan again later."
    )


def msg_unreachable(host: str, port: int) -> str:
    return (
        f"We could not connect to {host} on port {port}. Check the name and port, then scan again."
    )


def msg_cert_pq(host: str, alg: str) -> str:
    return f"The certificate for {host} uses {alg}, a post-quantum signature algorithm."


def msg_cert_weak(subject: str, problems: Sequence[str]) -> str:
    return (
        f"The certificate {subject} uses {_join(problems)}. Attackers can break this today, "
        "without a quantum computer. Replace it now."
    )


def msg_cert_expired(host: str, when: str) -> str:
    return f"The certificate for {host} expired on {fmt_date(when)}. Browsers warn every visitor."


def msg_cert_not_yet_valid(host: str, when: str) -> str:
    return (
        f"The certificate for {host} is not valid until {fmt_date(when)}. "
        "Browsers show a warning until then."
    )


def msg_cert_untrusted(host: str) -> str:
    return (
        f"Browsers do not trust the certificate chain for {host}. Visitors see a security warning."
    )


def msg_cert_name_mismatch(host: str) -> str:
    return f"The certificate does not list {host}. Visitors see a security warning."


def msg_cert_expiring(host: str, when: str, days: int) -> str:
    return (
        f"The certificate for {host} expires on {fmt_date(when)}, {days} days after the scan. "
        "Renew it now and automate renewal."
    )


def msg_ssh_pq_ok(host: str, algs: Sequence[str], first: bool) -> str:
    where = ", and lists it first" if first else ""
    return f"The SSH server on {host} offers {algs[0]}, a post-quantum key exchange{where}."


def msg_ssh_unreachable(host: str, port: int) -> str:
    return f"We could not reach an SSH server on {host} port {port}."


def msg_ssh_classical(host: str) -> str:
    return (
        f"The SSH server on {host} offers only classical key exchange. Recorded SSH sessions "
        "could be decrypted once a large quantum computer exists."
    )


def msg_ssh_kex_weak(algs: Sequence[str]) -> str:
    return (
        f"The SSH server offers {_join(algs)}. These are weak today, before any quantum computer."
    )


def msg_ssh_kex_sha1(algs: Sequence[str]) -> str:
    return f"The SSH server offers {_join(algs)}, which relies on SHA-1. Remove it when you can."


def msg_ssh_dss() -> str:
    return "The SSH server offers an ssh-dss host key. DSA is weak, and OpenSSH 10.0 removed it."


def msg_ssh_rsa_sha1() -> str:
    return "The SSH server offers the ssh-rsa signature method, which uses SHA-1."


def msg_ssh_hostkey_qv() -> str:
    return (
        "The SSH host keys use classical signatures. Signatures cannot be recorded now and "
        "broken later. Nothing to change today."
    )


def msg_ssh_macos() -> str:
    return (
        "The server offers post-quantum key exchange and also ecdh-sha2-nistp256. "
        "The ssh client built into macOS prefers ecdh-sha2-nistp256, so Mac users get "
        "classical key exchange."
    )


# --------------------------------------------------------------------------- summary


def headline(overall: str, pq_default: int, graded: int, total: int, code_grade: str | None) -> str:
    parts: list[str] = []
    if overall == "?":
        parts.append("Not graded: no target gave a clear answer.")
    else:
        parts.append(f"Overall grade {overall}.")
    if total:
        noun, verb = ("endpoint", "uses") if total == 1 else ("endpoints", "use")
        parts.append(f"{pq_default} of {total} {noun} {verb} post-quantum key exchange by default.")
        if graded < total:
            parts.append(f"{total - graded} could not be graded.")
    if code_grade is not None:
        parts.append(f"Code grade {code_grade}.")
    return " ".join(parts)


GLOSSARY: Sequence[tuple[str, str]] = (
    (
        "HNDL (harvest now, decrypt later)",
        "Recording encrypted traffic today to decrypt it once a large quantum computer exists.",
    ),
    (
        "Hybrid key exchange",
        "Combining a classical method (X25519) with a post-quantum one (ML-KEM). "
        "Both must be broken to read the traffic.",
    ),
    (
        "ML-KEM",
        "Module-Lattice Key Encapsulation Mechanism. The NIST post-quantum standard for key "
        "exchange (FIPS 203).",
    ),
    (
        "ML-DSA",
        "Module-Lattice Digital Signature Algorithm. The NIST post-quantum standard for "
        "signatures (FIPS 204).",
    ),
    (
        "TLS 1.3",
        "The current version of the protocol behind HTTPS. Post-quantum key exchange is "
        "defined only for TLS 1.3.",
    ),
    (
        "CBOM",
        "Cryptography Bill of Materials. A machine-readable list of the cryptography a system "
        "uses (CycloneDX 1.6).",
    ),
    (
        "Mosca's inequality",
        "If data must stay secret longer than the time left before quantum attacks, minus "
        "migration time, act now.",
    ),
)

LIMITATIONS: Sequence[str] = (
    "We test one IP address per host. Other servers behind the same name may differ.",
    "Grades use the regular connection. HTTP/3 results are shown but never change the grade.",
    "Inconclusive does not mean no. Network problems can hide support.",
    "No findings is not proof of safety. We only see what we can test or read.",
    "We test from the outside. We cannot see the link from a CDN to your server.",
    "Code scanning reads text patterns. It can miss cryptography or flag code that is never run.",
    "Grades follow rubric v1. The urgent flag changes priorities, never grades.",
)

PROBES: Sequence[str] = (
    "A TLS 1.3 hello offering only x25519, then secp256r1 if needed (the control test).",
    "One TLS 1.3 hello per post-quantum group, each offering only that group.",
    "A hello offering X25519MLKEM768 and x25519, to see which one the server prefers.",
    "A browser-like hello with a real ML-KEM-768 key share, to catch dropped large handshakes.",
    "Short hellos for TLS 1.0, 1.1 and 1.2, to see which old versions are accepted.",
    "A normal TLS connection to read the certificate chain (a second one only if the first fails).",
    "One HTTPS HEAD request to read the server headers, which name the software in use.",
    "If the site offers HTTP/3, one or two QUIC hellos over UDP, to see what HTTP/3 browsers get.",
    "If asked, one SSH connection that reads the server's algorithm list and then closes.",
)


# --------------------------------------------------------------------------- short version

_AT_RISK = frozenset(
    {
        KexStatus.CLASSICAL_ONLY,
        KexStatus.NO_TLS13,
        KexStatus.PQ_OBSOLETE_ONLY,
        KexStatus.PQ_SUPPORTED_NOT_PREFERRED,
    }
)


def short_version(report: Report) -> list[str]:
    """Three to five plain sentences for "The short version" (PLAN §7.1 item 2)."""
    s = report.summary
    out = [
        "Not graded: no target gave a clear answer."
        if s.overall_grade == "?"
        else f"Overall grade {s.overall_grade.value}."
    ]
    eps = report.endpoints
    if eps:
        pq = sum(1 for ep in eps if ep.tls and ep.tls.kex_status == KexStatus.PQ_DEFAULT)
        noun, verb = ("endpoint", "uses") if len(eps) == 1 else ("endpoints", "use")
        out.append(
            f"{pq} of {len(eps)} {noun} already {verb} post-quantum key exchange by default."
        )
        risky = [ep for ep in eps if ep.tls and ep.tls.kex_status in _AT_RISK]
        if len(risky) == 1:
            out.append(
                f"Traffic to {risky[0].host} could be recorded today and decrypted once a large "
                "quantum computer exists."
            )
        elif risky:
            out.append(
                f"Traffic to {len(risky)} endpoints could be recorded today and decrypted once a "
                "large quantum computer exists."
            )
    if s.top_actions:
        out.append(f"Start with: {s.top_actions[0].title}.")
    if report.code is not None and s.code_grade is not None:
        out.append(f"Your code has grade {s.code_grade.grade.value}.")
    upcoming = [d for d in report.deadlines if d.days_remaining >= 0]
    if upcoming:
        d = upcoming[0]
        out.append(f"Next deadline: {d.title}, {deadline_when(d.date, d.days_remaining)}.")
    cert_trouble = any(
        f.rule_id.startswith("CERT-") and f.rule_id not in ("CERT-QV-SIG", "CERT-PQ")
        for f in report.findings
    )
    if (
        len(out) < 5
        and not cert_trouble
        and any(f.rule_id == "CERT-QV-SIG" for f in report.findings)
    ):
        out.append("Certificates: nothing to change today; make sure renewal is automated.")
    return out[:5]
