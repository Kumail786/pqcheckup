"""Probe sequence against real ``openssl s_server`` (OpenSSL >= 3.5) (IMPLEMENTATION_PLAN §9)."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqcheckup.models import GroupSupport, KexStatus, ProbeOutcome, ScanOptions, TlsResult
from pqcheckup.net.scan import scan_endpoint
from pqcheckup.net.tlsprobe import probe_tls
from tests.helpers import pki
from tests.net.openssl_server import ServerStartError, openssl_server

pytestmark = pytest.mark.openssl

OPTS = ScanOptions(timeout_s=3.0, endpoint_budget_s=40)


@pytest.fixture(scope="module")
def leaf() -> tuple[bytes, bytes]:
    return pki.make_cert(None, "localhost")


def _probe(openssl_bin: str, tmp_path: Path, leaf: tuple[bytes, bytes], *args: str) -> TlsResult:
    with openssl_server(openssl_bin, tmp_path, cert=leaf, args=args) as srv:
        return probe_tls(srv.target(), OPTS)


def _support(tls: TlsResult) -> dict[int, GroupSupport]:
    return {g.code: g.support for g in tls.groups}


def test_hybrid_server_is_pq_default(
    openssl_bin: str, tmp_path: Path, leaf: tuple[bytes, bytes]
) -> None:
    tls = _probe(openssl_bin, tmp_path, leaf, "-tls1_3", "-groups", "X25519MLKEM768:X25519")
    assert tls.kex_status == KexStatus.PQ_DEFAULT
    support = _support(tls)
    assert support[0x11EC] == GroupSupport.SUPPORTED
    assert support[0x11EB] == GroupSupport.NOT_SUPPORTED
    assert tls.preferred_group == 0x11EC
    assert tls.realistic_status == "ok"
    assert tls.realistic is not None
    assert tls.realistic.outcome == ProbeOutcome.SERVER_HELLO
    assert tls.realistic.selected_group == 0x11EC
    assert tls.realistic.server_share_len == 1120
    assert tls.versions.tls1_3 is True
    assert tls.versions.tls1_2 is False  # -tls1_3 only
    assert tls.errors == []


def test_classical_server_is_classical_only(
    openssl_bin: str, tmp_path: Path, leaf: tuple[bytes, bytes]
) -> None:
    tls = _probe(openssl_bin, tmp_path, leaf, "-groups", "X25519:secp256r1")
    assert tls.kex_status == KexStatus.CLASSICAL_ONLY
    assert set(_support(tls).values()) == {GroupSupport.NOT_SUPPORTED}
    assert tls.versions.tls1_2 is True
    assert tls.versions.tls1_3 is True
    tls12 = next(p for p in tls.legacy_probes if p.name == "version:tls1.2")
    assert tls12.downgrade_sentinel  # a TLS 1.3 server marks its TLS 1.2 answers
    assert tls.preferred_group == 0x001D
    assert tls.realistic is not None and tls.realistic.server_share_len == 32


def test_tls12_only_server_is_no_tls13(
    openssl_bin: str, tmp_path: Path, leaf: tuple[bytes, bytes]
) -> None:
    tls = _probe(openssl_bin, tmp_path, leaf, "-tls1_2")
    assert tls.kex_status == KexStatus.NO_TLS13
    assert tls.control is not None and tls.control.alert == 70
    assert set(_support(tls).values()) == {GroupSupport.NOT_TESTED}
    assert tls.versions.tls1_2 is True and tls.versions.tls1_3 is False
    assert tls.realistic_status == "skipped:no-tls13"


def test_serverpref_classical_first_is_not_preferred(
    openssl_bin: str, tmp_path: Path, leaf: tuple[bytes, bytes]
) -> None:
    tls = _probe(openssl_bin, tmp_path, leaf, "-serverpref", "-groups", "X25519:X25519MLKEM768")
    assert tls.kex_status == KexStatus.PQ_SUPPORTED_NOT_PREFERRED
    assert _support(tls)[0x11EC] == GroupSupport.SUPPORTED
    assert tls.preferred_group == 0x001D
    assert tls.preference is not None and tls.preference.selected_group == 0x001D


def test_tls10_legacy_server(openssl_bin: str, tmp_path: Path, leaf: tuple[bytes, bytes]) -> None:
    try:
        tls = _probe(openssl_bin, tmp_path, leaf, "-tls1", "-cipher", "DEFAULT@SECLEVEL=0")
    except ServerStartError as exc:
        pytest.skip(f"s_server refuses TLS 1.0 on this build: {exc}")
    if tls.versions.tls1_0 is not True:
        pytest.skip("this OpenSSL build does not negotiate TLS 1.0 even at SECLEVEL=0")
    assert tls.versions.tls1_0 is True
    assert tls.versions.tls1_2 is False
    assert tls.kex_status == KexStatus.NO_TLS13


def test_full_endpoint_scan_against_s_server(
    openssl_bin: str, tmp_path: Path, leaf: tuple[bytes, bytes]
) -> None:
    with openssl_server(
        openssl_bin, tmp_path, cert=leaf, args=["-groups", "X25519MLKEM768:X25519"]
    ) as srv:
        ep = scan_endpoint(srv.spec(), OPTS)
    assert ep.error is None
    assert ep.ip == "127.0.0.1"
    assert ep.tls is not None and ep.tls.kex_status == KexStatus.PQ_DEFAULT
    assert ep.cert is not None and ep.cert.chain and ep.cert.chain[0].subject == "CN=localhost"
    assert ep.cert.trusted is False  # self-signed
    assert ep.cert.hostname_match is True
    assert ep.duration_ms < OPTS.endpoint_budget_s * 1000
    assert ep.scanned_at.endswith("Z")
