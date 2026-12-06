"""Endpoint findings follow the §7.2 table exactly."""

from __future__ import annotations

import dataclasses

import pytest

from pqcheckup import constants
from pqcheckup.knowledge import load_knowledge
from pqcheckup.models import (
    Category,
    Confidence,
    Context,
    EndpointResult,
    GroupResult,
    GroupSupport,
    KexStatus,
    ProbeOutcome,
    Severity,
    make_finding_id,
)
from pqcheckup.risk.endpoint_findings import ENDPOINT_RULE_IDS, findings_for_endpoint
from tests.risk.factories import endpoint, endpoint_stems

KB = load_knowledge()


def _ids(ep: EndpointResult) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings_for_endpoint(ep, KB):
        out.setdefault(f.rule_id, []).append(f)
    return out


@pytest.mark.parametrize("stem", endpoint_stems())
def test_invariants(stem: str) -> None:
    ep = endpoint(stem)
    findings = findings_for_endpoint(ep, KB)
    target = f"{ep.host}:{ep.port}"
    assert findings
    assert len({f.id for f in findings}) == len(findings)
    for f in findings:
        assert f.rule_id in ENDPOINT_RULE_IDS
        assert f.context == Context.ENDPOINT
        assert f.target == target
        assert f.location is None
        assert f.algorithm is None or f.algorithm in constants.ALGORITHM_IDS
        assert f.title and f.message
        assert set(f.remediation_ids) <= set(constants.REMEDIATION_IDS)
        if f.category == Category.PQ:
            assert f.remediation_ids == []
        key = f.evidence.get("port", "")
        expected = make_finding_id(f.rule_id, target, evidence_key=f"ssh:{key}" if key else "")
        if f.rule_id not in ("CERT-WEAK", "TLS-CDN-ORIGIN-LEG"):
            assert f.id == expected
        if f.rule_id in (
            "TLS-PQ-LARGE-HELLO-FAIL",
            "SSH-MACOS-CLIENT-CLASSICAL",
            "TLS-H3-ADVERTISED",
        ):
            assert f.confidence == Confidence.MEDIUM
        else:
            assert f.confidence == Confidence.HIGH


def test_pq_default_with_legacy_tls() -> None:
    ids = _ids(endpoint("endpoint_pq_default_legacy"))
    assert set(ids) == {"TLS-PQ-OK", "TLS-LEGACY-VERSION", "TLS-CDN-ORIGIN-LEG", "CERT-QV-SIG"}
    legacy = ids["TLS-LEGACY-VERSION"][0]
    assert (legacy.category, legacy.severity) == (Category.WEAK, Severity.HIGH)
    assert legacy.remediation_ids == ["tls.disable_legacy_versions"]
    assert "X25519MLKEM768" in ids["TLS-PQ-OK"][0].message
    cert = ids["CERT-QV-SIG"][0]
    assert (cert.category, cert.severity) == (Category.QV_SIG, Severity.LOW)
    assert "Nothing to change today" in cert.message
    assert cert.remediation_ids == ["cert.no_public_pq_yet"]
    origin = ids["TLS-CDN-ORIGIN-LEG"][0]
    assert (origin.category, origin.severity) == (Category.HYGIENE, Severity.INFO)


def test_classical_with_pq_ssh() -> None:
    ids = _ids(endpoint("endpoint_classical_ssh_pq"))
    assert set(ids) == {
        "TLS-KEX-CLASSICAL",
        "CERT-QV-SIG",
        "SSH-PQ-OK",
        "SSH-HOSTKEY-SHA1",
        "SSH-HOSTKEY-QV",
        "SSH-MACOS-CLIENT-CLASSICAL",
    }
    kex = ids["TLS-KEX-CLASSICAL"][0]
    assert (kex.category, kex.severity, kex.algorithm) == (Category.QV_KEX, Severity.HIGH, "X25519")
    assert "harvest now, decrypt later" in kex.message
    assert kex.remediation_ids == ["tls.generic_hybrid", "provider.ask_pq"]
    mac = ids["SSH-MACOS-CLIENT-CLASSICAL"][0]
    assert (mac.category, mac.severity) == (Category.QV_KEX, Severity.LOW)
    assert mac.remediation_ids == ["macos.ssh_client_pq_first"]
    assert ids["SSH-HOSTKEY-SHA1"][0].severity == Severity.MEDIUM
    assert ids["SSH-HOSTKEY-QV"][0].remediation_ids == []


def test_no_tls13() -> None:
    ids = _ids(endpoint("endpoint_no_tls13_nginx_ubuntu"))
    f = ids["TLS-NO-TLS13"][0]
    assert (f.category, f.severity) == (Category.QV_KEX, Severity.HIGH)
    assert f.remediation_ids == ["tls.enable_tls13", "nginx.hybrid", "distro.ubuntu"]
    assert "2 Jan 2030" in f.message


def test_pq_not_preferred() -> None:
    f = _ids(endpoint("endpoint_pq_not_preferred_iis"))["TLS-PQ-NOT-PREFERRED"][0]
    assert (f.category, f.severity) == (Category.QV_KEX, Severity.MEDIUM)
    assert f.remediation_ids == ["iis.hybrid"]


def test_weak_and_untrusted_certificate() -> None:
    ids = _ids(endpoint("endpoint_weak_cert"))
    assert len(ids["CERT-WEAK"]) == 1  # leaf only; the self-signed root is skipped
    weak = ids["CERT-WEAK"][0]
    assert (weak.category, weak.severity, weak.algorithm) == (
        Category.WEAK,
        Severity.CRITICAL,
        "RSA",
    )
    assert "RSA-1024" in weak.message and "SHA-1" in weak.message
    assert weak.remediation_ids == ["cert.replace_weak"]
    assert ids["CERT-UNTRUSTED"][0].remediation_ids == ["cert.fix_invalid"]
    assert "CERT-NAME-MISMATCH" not in ids  # hostname_match is None, not False


def test_inconclusive_only() -> None:
    assert set(_ids(endpoint("endpoint_inconclusive"))) == {"TLS-INCONCLUSIVE"}


# --------------------------------------------------------------------------- mutations
def _tls(ep: EndpointResult, **changes: object) -> EndpointResult:
    assert ep.tls is not None
    return dataclasses.replace(ep, tls=dataclasses.replace(ep.tls, **changes))


def test_large_hello_failure() -> None:
    ep = _tls(endpoint("endpoint_pq_default_sucuri"), realistic_status="failed")
    f = _ids(ep)["TLS-PQ-LARGE-HELLO-FAIL"][0]
    assert (f.category, f.severity, f.confidence) == (
        Category.HYGIENE,
        Severity.MEDIUM,
        Confidence.MEDIUM,
    )
    assert f.remediation_ids == ["provider.ask_pq"]


def test_large_hello_needs_control_ok() -> None:
    ep = endpoint("endpoint_pq_default_sucuri")
    assert ep.tls is not None and ep.tls.control is not None
    bad = dataclasses.replace(ep.tls.control, outcome=ProbeOutcome.TIMEOUT, is_hrr=False)
    ep = _tls(ep, realistic_status="failed", control=bad)
    assert "TLS-PQ-LARGE-HELLO-FAIL" not in _ids(ep)


def test_obsolete_groups() -> None:
    ep = endpoint("endpoint_pq_default_sucuri")
    assert ep.tls is not None
    kyber = GroupResult(
        code=0x6399,
        name="X25519Kyber768Draft00",
        kind="pq_obsolete",
        support=GroupSupport.SUPPORTED,
    )
    others = [g for g in ep.tls.groups if g.code != 0x6399]
    offered = _ids(_tls(ep, groups=[*others, kyber]))
    assert offered["TLS-PQ-OBSOLETE-OFFERED"][0].severity == Severity.INFO
    only = [
        dataclasses.replace(g, support=GroupSupport.NOT_SUPPORTED)
        for g in others
        if g.kind == "pq_standard"
    ]
    ids = _ids(_tls(ep, groups=[*only, kyber], kex_status=KexStatus.PQ_OBSOLETE_ONLY))
    f = ids["TLS-PQ-OBSOLETE-ONLY"][0]
    assert (f.category, f.severity) == (Category.QV_KEX, Severity.MEDIUM)
    assert "TLS-PQ-OBSOLETE-OFFERED" not in ids


def test_unreachable() -> None:
    ep = dataclasses.replace(endpoint("endpoint_inconclusive"), tls=None, cert=None)
    ids = _ids(ep)
    assert set(ids) == {"TLS-UNREACHABLE"}
    assert ids["TLS-UNREACHABLE"][0].severity == Severity.INFO


def _cert(ep: EndpointResult, *, leaf: dict[str, object] | None = None, **changes: object):
    assert ep.cert is not None
    chain = list(ep.cert.chain)
    if leaf:
        chain[0] = dataclasses.replace(chain[0], **leaf)
    return dataclasses.replace(ep, cert=dataclasses.replace(ep.cert, chain=chain, **changes))


def test_certificate_hygiene() -> None:
    base = endpoint("endpoint_pq_default_sucuri")
    expired = _ids(_cert(base, leaf={"days_remaining": -3}, trusted=False))
    assert "CERT-EXPIRED" in expired and "CERT-UNTRUSTED" not in expired
    assert expired["CERT-EXPIRED"][0].severity == Severity.HIGH
    soon = _ids(_cert(base, leaf={"days_remaining": 10}))
    assert soon["CERT-EXPIRING-SOON"][0].severity == Severity.MEDIUM
    assert "CERT-EXPIRING-SOON" not in _ids(_cert(base, leaf={"days_remaining": 15}))
    mismatch = _ids(_cert(base, hostname_match=False, trusted=False))
    assert "CERT-NAME-MISMATCH" in mismatch and "CERT-UNTRUSTED" not in mismatch
    future = _ids(_cert(base, leaf={"not_before": "2027-01-01T00:00:00Z"}))
    assert "CERT-NOT-YET-VALID" in future
    for rule in ("CERT-EXPIRED", "CERT-EXPIRING-SOON"):
        assert {**expired, **soon}[rule][0].remediation_ids == ["cert.fix_invalid"]


def test_pq_certificate() -> None:
    ep = _cert(endpoint("endpoint_pq_default_sucuri"), leaf={"key_algorithm": "ML-DSA-65"})
    ids = _ids(ep)
    assert "CERT-PQ" in ids and "CERT-QV-SIG" not in ids
    assert ids["CERT-PQ"][0].category == Category.PQ


def test_sha1_signed_intermediate_is_weak() -> None:
    ep = endpoint("endpoint_pq_default_legacy")
    assert ep.cert is not None
    chain = list(ep.cert.chain)
    chain[1] = dataclasses.replace(chain[1], signature_hash="SHA-1", self_signed=False)
    weak = _ids(dataclasses.replace(ep, cert=dataclasses.replace(ep.cert, chain=chain)))
    assert weak["CERT-WEAK"][0].algorithm == "SHA-1"


def _ssh(ep: EndpointResult, **changes: object) -> EndpointResult:
    assert ep.ssh is not None
    return dataclasses.replace(ep, ssh=dataclasses.replace(ep.ssh, **changes))


def test_ssh_classical_and_weak() -> None:
    ep = _ssh(
        endpoint("endpoint_classical_ssh_pq"),
        banner="SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11",
        software="OpenSSH",
        software_version="8.2p1",
        kex_algorithms=[
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group1-sha1",
        ],
        pq_kex=[],
        pq_kex_first=False,
        host_key_algorithms=["ssh-ed25519", "ssh-dss"],
        weak_host_keys=["ssh-dss"],
    )
    ids = _ids(ep)
    classical = ids["SSH-KEX-CLASSICAL"][0]
    assert (classical.category, classical.severity) == (Category.QV_KEX, Severity.HIGH)
    assert classical.remediation_ids == ["openssh.pq_kex"]
    assert ids["SSH-KEX-WEAK"][0].severity == Severity.HIGH
    assert ids["SSH-KEX-SHA1"][0].severity == Severity.MEDIUM
    assert ids["SSH-HOSTKEY-DSS"][0].remediation_ids == ["openssh.remove_weak"]
    assert "SSH-MACOS-CLIENT-CLASSICAL" not in ids  # no PQ kex offered
    assert "SSH-PQ-OK" not in ids


def test_ssh_dropbear_and_unknown_software() -> None:
    base = endpoint("endpoint_classical_ssh_pq")
    classical = {"kex_algorithms": ["curve25519-sha256"], "pq_kex": [], "pq_kex_first": False}
    dropbear = _ids(_ssh(base, software="dropbear", software_version="2022.83", **classical))
    assert dropbear["SSH-KEX-CLASSICAL"][0].remediation_ids == ["dropbear.upgrade"]
    unknown = _ids(_ssh(base, **classical))
    assert unknown["SSH-KEX-CLASSICAL"][0].remediation_ids == ["provider.ask_pq"]


def test_ssh_unreachable() -> None:
    ids = _ids(_ssh(endpoint("endpoint_classical_ssh_pq"), reachable=False, error="timed out"))
    assert ids["SSH-UNREACHABLE"][0].severity == Severity.INFO
    assert not any(r.startswith("SSH-") and r != "SSH-UNREACHABLE" for r in ids)


def test_ssh_pq_host_key_suppresses_qv() -> None:
    ep = _ssh(endpoint("endpoint_classical_ssh_pq"), host_key_algorithms=["ssh-mldsa65"])
    assert "SSH-HOSTKEY-QV" not in _ids(ep)


def test_input_is_not_mutated() -> None:
    ep = endpoint("endpoint_pq_default_legacy")
    before = dataclasses.asdict(ep)
    findings_for_endpoint(ep, KB)
    assert dataclasses.asdict(ep) == before
