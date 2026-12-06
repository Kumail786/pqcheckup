"""Test PKI factory (IMPLEMENTATION_PLAN.md §2 step 7). Coordinator-owned.

All keys are generated at runtime; no private key is ever committed.

    ca = make_ca()                                   # (cert_pem, key_pem), EC P-256 by default
    leaf = make_cert(ca, "localhost")                # CA-signed leaf
    weak = make_cert(None, "weak.test", key="rsa-1024", sig_hash="sha1")   # self-signed
    pq = make_cert(None, "pq.test", key="mldsa65")   # ML-DSA-65 self-signed

``sig_hash`` applies to the *signer* (the CA, or the key itself when ``ca`` is None). pyca refuses
SHA-1 certificate signatures, so ``sig_hash="sha1"`` re-signs the TBS by hand; it needs an RSA
signer. Ed25519 and ML-DSA signers ignore ``sig_hash`` (their algorithms fix the hash).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

KeyKind = Literal["ec-p256", "ec-p384", "rsa-2048", "rsa-1024", "ed25519", "mldsa65"]
SigHash = Literal["sha256", "sha384", "sha1"]
PemPair = tuple[bytes, bytes]  # (cert_pem, key_pem)

__all__ = ["KeyKind", "PemPair", "SigHash", "generate_key", "make_ca", "make_cert"]

_SHA256_RSA_OID_TLV = bytes.fromhex("06092A864886F70D01010B")  # 1.2.840.113549.1.1.11
_SHA1_RSA_OID_TLV = bytes.fromhex("06092A864886F70D010105")  # 1.2.840.113549.1.1.5


def generate_key(kind: KeyKind):  # -> a cryptography private key
    if kind == "ec-p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "ec-p384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind == "rsa-2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == "rsa-1024":
        return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 - deliberately weak
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if kind == "mldsa65":
        return mldsa.MLDSA65PrivateKey.generate()
    raise ValueError(f"unknown key kind {kind!r}")


def _key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _load_key(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)


def _hash_for(signer, sig_hash: SigHash):
    if isinstance(signer, ed25519.Ed25519PrivateKey | mldsa.MLDSA65PrivateKey):
        return None
    return {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha1": hashes.SHA256()}[sig_hash]


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der_read(buf: bytes, pos: int) -> tuple[int, int, int]:
    """Return (tag, value_start, value_end) of the TLV at ``pos``."""
    tag = buf[pos]
    first = buf[pos + 1]
    if first < 0x80:
        return tag, pos + 2, pos + 2 + first
    n = first & 0x7F
    length = int.from_bytes(buf[pos + 2 : pos + 2 + n], "big")
    start = pos + 2 + n
    return tag, start, start + length


def _resign_sha1(cert: x509.Certificate, signer: rsa.RSAPrivateKey) -> x509.Certificate:
    """Rewrite a sha256WithRSAEncryption certificate as sha1WithRSAEncryption and re-sign it."""
    der = cert.public_bytes(serialization.Encoding.DER)
    _, outer_start, _ = _der_read(der, 0)
    _, _, tbs_end = _der_read(der, outer_start)
    _, _, alg_end = _der_read(der, tbs_end)
    tbs, alg = der[outer_start:tbs_end], der[tbs_end:alg_end]
    if tbs.count(_SHA256_RSA_OID_TLV) != 1 or alg.count(_SHA256_RSA_OID_TLV) != 1:
        raise ValueError("expected exactly one sha256WithRSAEncryption OID in TBS and algId")
    tbs = tbs.replace(_SHA256_RSA_OID_TLV, _SHA1_RSA_OID_TLV)
    alg = alg.replace(_SHA256_RSA_OID_TLV, _SHA1_RSA_OID_TLV)
    signature = signer.sign(tbs, padding.PKCS1v15(), hashes.SHA1())  # noqa: S303 - test-only weak cert
    bitstring = b"\x03" + _der_len(len(signature) + 1) + b"\x00" + signature
    body = tbs + alg + bitstring
    return x509.load_der_x509_certificate(b"\x30" + _der_len(len(body)) + body)


def _san(entries: Sequence[str]) -> x509.SubjectAlternativeName:
    names: list[x509.GeneralName] = []
    for entry in entries:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(entry)))
        except ValueError:
            names.append(x509.DNSName(entry))
    return x509.SubjectAlternativeName(names)


def _build(
    *,
    subject_cn: str,
    subject_key,
    issuer_name: x509.Name | None,
    issuer_key,
    issuer_ski: x509.SubjectKeyIdentifier | None,
    is_ca: bool,
    sig_hash: SigHash,
    not_before: datetime | None,
    not_after: datetime | None,
    san: Sequence[str] | None,
) -> x509.Certificate:
    now = datetime.now(UTC)
    not_before = not_before or now - timedelta(days=1)
    not_after = not_after or now + timedelta(days=90)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    public_key = subject_key.public_key()
    ski = x509.SubjectKeyIdentifier.from_public_key(public_key)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name or subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski or ski),
            critical=False,
        )
    )
    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        ).add_extension(_san(san if san is not None else [subject_cn]), critical=False)

    cert = builder.sign(issuer_key, _hash_for(issuer_key, sig_hash))
    if sig_hash == "sha1":
        if not isinstance(issuer_key, rsa.RSAPrivateKey):
            raise ValueError("sig_hash='sha1' needs an RSA signer")
        cert = _resign_sha1(cert, issuer_key)
    return cert


def make_ca(
    key: KeyKind = "ec-p256",
    *,
    cn: str = "Post-Quantum Checkup Test CA",
    sig_hash: SigHash = "sha256",
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> PemPair:
    """Self-signed CA certificate. Returns ``(cert_pem, key_pem)``."""
    ca_key = generate_key(key)
    cert = _build(
        subject_cn=cn,
        subject_key=ca_key,
        issuer_name=None,
        issuer_key=ca_key,
        issuer_ski=None,
        is_ca=True,
        sig_hash=sig_hash,
        not_before=not_before,
        not_after=not_after or datetime.now(UTC) + timedelta(days=3650),
        san=None,
    )
    return cert.public_bytes(serialization.Encoding.PEM), _key_pem(ca_key)


def make_cert(
    ca: PemPair | None,
    cn: str,
    *,
    key: KeyKind = "ec-p256",
    sig_hash: SigHash = "sha256",
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    san: Sequence[str] | None = None,
) -> PemPair:
    """Leaf certificate for ``cn`` signed by ``ca`` (or self-signed when ``ca`` is None).

    Defaults: valid from yesterday for 90 days, SAN = [cn] (IP literals become iPAddress SANs).
    Returns ``(cert_pem, key_pem)``.
    """
    leaf_key = generate_key(key)
    if ca is None:
        issuer_name, issuer_key, issuer_ski = None, leaf_key, None
    else:
        ca_cert = x509.load_pem_x509_certificate(ca[0])
        issuer_key = _load_key(ca[1])
        issuer_name = ca_cert.subject
        issuer_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    cert = _build(
        subject_cn=cn,
        subject_key=leaf_key,
        issuer_name=issuer_name,
        issuer_key=issuer_key,
        issuer_ski=issuer_ski,
        is_ca=False,
        sig_hash=sig_hash,
        not_before=not_before,
        not_after=not_after,
        san=san,
    )
    return cert.public_bytes(serialization.Encoding.PEM), _key_pem(leaf_key)
