"""Certificate description (pure) and chain fetching against s_server (IMPLEMENTATION_PLAN §9)."""

from __future__ import annotations

import hashlib
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from pqcheckup import constants
from pqcheckup.models import CertResult, ScanOptions
from pqcheckup.net.certs import describe_certificate, fetch_chain, hostname_matches
from tests.helpers import pki
from tests.net.openssl_server import openssl_server

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
HAS_CHAIN_API = sys.version_info >= (3, 13)


def _der(pem: bytes) -> bytes:
    return x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)


# --------------------------------------------------------------------------- describe (pure)
@pytest.mark.parametrize(
    ("key", "sig_hash", "algorithm", "size", "curve", "hash_name", "sig_name"),
    [
        ("ec-p256", "sha256", "ECDSA", 256, "P-256", "SHA-256", "ecdsa-with-SHA256"),
        ("ec-p384", "sha384", "ECDSA", 384, "P-384", "SHA-384", "ecdsa-with-SHA384"),
        ("rsa-2048", "sha256", "RSA", 2048, None, "SHA-256", "sha256WithRSAEncryption"),
        ("rsa-1024", "sha1", "RSA", 1024, None, "SHA-1", "sha1WithRSAEncryption"),
        ("ed25519", "sha256", "Ed25519", None, None, None, "Ed25519"),
        ("mldsa65", "sha256", "ML-DSA-65", None, None, None, "ML-DSA-65"),
    ],
)
def test_describe_self_signed(
    key: pki.KeyKind,
    sig_hash: pki.SigHash,
    algorithm: str,
    size: int | None,
    curve: str | None,
    hash_name: str | None,
    sig_name: str,
) -> None:
    pem, _ = pki.make_cert(None, "leaf.test", key=key, sig_hash=sig_hash)
    der = _der(pem)
    info = describe_certificate(der, 0, NOW)
    assert info.key_algorithm == algorithm and algorithm in constants.ALGORITHM_IDS
    assert info.key_size == size
    assert info.curve == curve
    assert info.signature_hash == hash_name
    assert info.signature_algorithm == sig_name
    assert info.subject == "CN=leaf.test" and info.issuer == "CN=leaf.test"
    assert info.self_signed and not info.is_ca
    assert info.san_dns == ["leaf.test"]
    assert info.sha256_fingerprint == hashlib.sha256(der).hexdigest()
    spki = (
        x509.load_der_x509_certificate(der)
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    assert info.spki_sha256 == hashlib.sha256(spki).hexdigest()
    assert info.not_after.endswith("Z")


def test_describe_ca_and_dates() -> None:
    ca = pki.make_ca(not_after=NOW + timedelta(days=100))
    info = describe_certificate(_der(ca[0]), 1, NOW)
    assert info.is_ca and info.self_signed
    assert info.position == 1
    assert info.days_remaining == 100
    assert info.issuer_org is None
    leaf_pem, _ = pki.make_cert(
        ca, "a.test", not_before=NOW - timedelta(days=10), not_after=NOW - timedelta(days=1)
    )
    leaf = describe_certificate(_der(leaf_pem), 0, NOW)
    assert leaf.days_remaining < 0 and leaf.lifetime_days == 9
    assert leaf.issuer == "CN=Post-Quantum Checkup Test CA" and not leaf.self_signed


def test_describe_rejects_garbage() -> None:
    with pytest.raises(ValueError, match="unparseable"):
        describe_certificate(b"\x30\x03\x02\x01\x00", 0, NOW)
    with pytest.raises(ValueError):
        describe_certificate(b"not a certificate", 0, NOW)


@pytest.mark.parametrize(
    ("san", "host", "expected"),
    [
        (["example.com"], "example.com", True),
        (["Example.COM"], "example.com.", True),
        (["*.example.com"], "www.example.com", True),
        (["*.example.com"], "example.com", False),
        (["*.example.com"], "a.b.example.com", False),
        (["*.com"], "example.com", False),
        (["w*.example.com"], "www.example.com", False),
        (["other.test"], "localhost", False),
        (["127.0.0.1"], "127.0.0.1", True),
        (["127.0.0.1"], "127.0.0.2", False),
    ],
)
def test_hostname_matching(san: list[str], host: str, expected: bool) -> None:
    pem, _ = pki.make_cert(None, "cn.test", san=san)
    assert hostname_matches(_der(pem), host) is expected


# --------------------------------------------------------------------------- fetch (s_server)
def _fetch(
    openssl_bin: str,
    tmp_path: Path,
    cert: tuple[bytes, bytes],
    *,
    ca_file: str | None,
    args: tuple[str, ...] = (),
) -> CertResult:
    opts = ScanOptions(timeout_s=3, ca_file=ca_file)
    with openssl_server(openssl_bin, tmp_path / "srv", cert=cert, args=args) as srv:
        return fetch_chain(srv.target(), "localhost", opts, now=NOW)


@pytest.fixture
def ca(tmp_path: Path) -> tuple[tuple[bytes, bytes], str]:
    pair = pki.make_ca()
    path = tmp_path / "ca.pem"
    path.write_bytes(pair[0])
    return pair, str(path)


@pytest.mark.openssl
def test_untrusted_then_trusted_via_ca_file(
    openssl_bin: str, tmp_path: Path, ca: tuple[tuple[bytes, bytes], str]
) -> None:
    pair, ca_file = ca
    leaf = pki.make_cert(pair, "localhost")
    untrusted = _fetch(openssl_bin, tmp_path, leaf, ca_file=None)
    assert untrusted.trusted is False
    assert "unable to get local issuer" in untrusted.verify_error
    assert untrusted.hostname_match is True
    assert untrusted.chain_source == ("unverified" if HAS_CHAIN_API else "leaf_only")
    assert untrusted.chain[0].subject == "CN=localhost"

    trusted = _fetch(openssl_bin, tmp_path, leaf, ca_file=ca_file)
    assert trusted.trusted is True
    assert trusted.hostname_match is True
    assert trusted.verify_error is None
    assert trusted.error is None
    if HAS_CHAIN_API:
        assert trusted.chain_source == "verified"
        assert [c.subject for c in trusted.chain] == [
            "CN=localhost",
            "CN=Post-Quantum Checkup Test CA",
        ]
        assert trusted.chain[1].is_ca
    assert trusted.negotiated_protocol == "TLSv1.3"
    assert trusted.negotiated_cipher


@pytest.mark.openssl
def test_expired_leaf(
    openssl_bin: str, tmp_path: Path, ca: tuple[tuple[bytes, bytes], str]
) -> None:
    pair, ca_file = ca
    # Anchor to NOW (what _fetch measures days_remaining against), not the wall clock: a leaf
    # dated from datetime.now() stops being "2 days before NOW" two days after NOW was written.
    # NOW is in the past, so this leaf is also expired for the real-time TLS verification.
    leaf = pki.make_cert(
        pair, "localhost", not_before=NOW - timedelta(days=30), not_after=NOW - timedelta(days=2)
    )
    result = _fetch(openssl_bin, tmp_path, leaf, ca_file=ca_file)
    assert result.trusted is False
    assert "expired" in result.verify_error
    assert result.hostname_match is True
    assert result.chain[0].days_remaining < 0


@pytest.mark.openssl
def test_name_mismatch(
    openssl_bin: str, tmp_path: Path, ca: tuple[tuple[bytes, bytes], str]
) -> None:
    pair, ca_file = ca
    leaf = pki.make_cert(pair, "other.test")
    result = _fetch(openssl_bin, tmp_path, leaf, ca_file=ca_file)
    assert result.hostname_match is False
    assert result.trusted is True  # the chain itself is fine
    assert "Hostname mismatch" in result.verify_error


@pytest.mark.openssl
def test_rsa1024_sha1_leaf(openssl_bin: str, tmp_path: Path) -> None:
    leaf = pki.make_cert(None, "localhost", key="rsa-1024", sig_hash="sha1")
    result = _fetch(
        openssl_bin, tmp_path, leaf, ca_file=None, args=("-cipher", "DEFAULT@SECLEVEL=0")
    )
    assert result.trusted is False
    info = result.chain[0]
    assert (info.key_algorithm, info.key_size, info.signature_hash) == ("RSA", 1024, "SHA-1")
    assert result.hostname_match is True


@pytest.mark.openssl
def test_mldsa65_leaf(openssl_bin: str, tmp_path: Path) -> None:
    leaf = pki.make_cert(None, "localhost", key="mldsa65")
    result = _fetch(openssl_bin, tmp_path, leaf, ca_file=None, args=("-tls1_3",))
    assert result.error is None, result.error
    assert result.trusted is False
    info = result.chain[0]
    assert info.key_algorithm == "ML-DSA-65"
    assert info.key_oid == "2.16.840.1.101.3.4.3.18"
    assert info.signature_hash is None
    assert result.hostname_match is True


def test_fetch_chain_never_raises(free_port: int) -> None:
    from pqcheckup.models import ResolvedTarget

    target = ResolvedTarget("localhost", "127.0.0.1", free_port)
    result = fetch_chain(target, "localhost", ScanOptions(timeout_s=1))
    assert result.chain == [] and result.error is not None
    assert "refused" in result.error
    bad_ca = fetch_chain(target, "localhost", ScanOptions(timeout_s=1, ca_file="/nonexistent.pem"))
    assert bad_ca.error is not None
