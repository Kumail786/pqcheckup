"""Certificate chain retrieval and description (IMPLEMENTATION_PLAN §5.4, probes #16-17).

1. A verifying handshake (system trust store plus ``options.ca_file``) on the pinned IP with
   SNI = host. Hostname matching is done here on the leaf (RFC 6125 rules), so an untrusted chain
   and a name mismatch are reported independently.
2. If verification fails, a second handshake with ``CERT_NONE`` (and the widest protocol range)
   reads the chain anyway, so the report can still describe it.

Chains come from ``get_verified_chain()``/``get_unverified_chain()`` on Python 3.13+; older
Pythons only expose the leaf (``chain_source = "leaf_only"``).
"""

from __future__ import annotations

import hashlib
import ssl
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from pqcheckup import constants
from pqcheckup.models import CertInfo, CertResult, ResolvedTarget, ScanOptions, utc_timestamp
from pqcheckup.net.connect import (
    ConnectionGate,
    SocketWatchdog,
    describe_socket_error,
    make_unverified_context,
    make_verified_context,
    open_tcp,
)
from pqcheckup.net.ipguard import parse_ip

__all__ = ["describe_certificate", "fetch_chain", "hostname_matches"]

MAX_CHAIN = 10
MAX_SAN = 100
_CURVE_NAME_TO_OID = {
    "secp256r1": "1.2.840.10045.3.1.7",
    "secp384r1": "1.3.132.0.34",
    "secp521r1": "1.3.132.0.35",
    "secp256k1": "1.3.132.0.10",
}
_HASH_NAMES = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
}
_SIG_NAMES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassa-pss",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}


# --------------------------------------------------------------------------- DER helpers
def _der_tlv(buf: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, value_start, value_end) of the TLV at ``pos``; raises ValueError when malformed."""
    if pos + 2 > len(buf):
        raise ValueError("truncated DER")
    tag = buf[pos]
    first = buf[pos + 1]
    if first < 0x80:
        start, length = pos + 2, first
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or pos + 2 + n > len(buf):
            raise ValueError("bad DER length")
        length = int.from_bytes(buf[pos + 2 : pos + 2 + n], "big")
        start = pos + 2 + n
    end = start + length
    if end > len(buf):
        raise ValueError("truncated DER value")
    return tag, start, end


def _spki_der(cert_der: bytes) -> bytes:
    """The subjectPublicKeyInfo TLV of a certificate, without loading the key."""
    _, cert_start, _ = _der_tlv(cert_der, 0)
    _, tbs_start, tbs_end = _der_tlv(cert_der, cert_start)
    pos = tbs_start
    tag, _, end = _der_tlv(cert_der, pos)
    if tag == 0xA0:  # [0] version
        pos = end
    for _ in range(5):  # serial, signature, issuer, validity, subject
        _, _, end = _der_tlv(cert_der, pos)
        pos = end
    _, _, end = _der_tlv(cert_der, pos)
    if end > tbs_end:
        raise ValueError("SPKI beyond tbsCertificate")
    return cert_der[pos:end]


# --------------------------------------------------------------------------- description
def _name(name: x509.Name) -> str:
    try:
        return name.rfc4514_string()[:512]
    except Exception:
        return "(unreadable name)"


def _org(name: x509.Name) -> str | None:
    try:
        attrs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    except Exception:
        return None
    if not attrs:
        return None
    value = attrs[0].value
    return (value if isinstance(value, str) else value.decode("utf-8", "replace"))[:256]


def _key_details(cert: x509.Certificate, key_oid: str) -> tuple[str, int | None, str | None]:
    family = constants.KEY_OIDS.get(key_oid)
    key_algorithm = "ECDSA" if family == "EC" else (family or "UNKNOWN-ASYM")
    if key_algorithm not in constants.ALGORITHM_IDS:
        key_algorithm = "UNKNOWN-ASYM"
    key_size: int | None = None
    curve: str | None = None
    try:
        key = cert.public_key()
    except Exception:
        return key_algorithm, None, None
    if isinstance(key, rsa.RSAPublicKey):
        key_size = key.key_size
    elif family in ("DSA", "DH"):  # avoid touching pyca's deprecated DSA class
        size = getattr(key, "key_size", None)
        key_size = size if isinstance(size, int) else None
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_size = key.curve.key_size
        curve_oid = _CURVE_NAME_TO_OID.get(key.curve.name)
        curve = constants.CURVE_OIDS.get(curve_oid, key.curve.name) if curve_oid else key.curve.name
    return key_algorithm, key_size, curve


def _signature_details(cert: x509.Certificate, sig_oid: str) -> tuple[str, str | None]:
    name = _SIG_NAMES.get(sig_oid) or constants.KEY_OIDS.get(sig_oid)
    if name is None:
        pyca_name = getattr(cert.signature_algorithm_oid, "_name", None)
        name = pyca_name if pyca_name and pyca_name != "Unknown OID" else sig_oid
    sig_hash = constants.SIG_HASH_OIDS.get(sig_oid)
    if sig_hash is None:
        try:
            algorithm = cert.signature_hash_algorithm
        except Exception:
            algorithm = None
        if algorithm is not None:
            sig_hash = _HASH_NAMES.get(algorithm.name, algorithm.name.upper())
    return name, sig_hash


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    except Exception:
        return False
    value = ext.value
    return bool(getattr(value, "ca", False))


def _san(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    """(dns names, ip addresses) from subjectAltName; empty when absent or unreadable."""
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    except Exception:
        return [], []
    value = ext.value
    if not isinstance(value, x509.SubjectAlternativeName):
        return [], []
    try:
        dns = [str(n)[:253] for n in value.get_values_for_type(x509.DNSName)][:MAX_SAN]
        ips = [str(n) for n in value.get_values_for_type(x509.IPAddress)][:MAX_SAN]
    except Exception:
        return [], []
    return dns, ips


def describe_certificate(der: bytes, position: int, now: datetime | None = None) -> CertInfo:
    """Describe one DER certificate. Raises ``ValueError`` only if it cannot be parsed at all."""
    try:
        return _describe(der, position, now or datetime.now(UTC))
    except Exception as exc:  # pyca parse errors, odd extensions, impossible dates ...
        raise ValueError(f"unparseable certificate ({type(exc).__name__})") from exc


def _describe(der: bytes, position: int, now: datetime) -> CertInfo:
    cert = x509.load_der_x509_certificate(der)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    key_oid = cert.public_key_algorithm_oid.dotted_string
    sig_oid = cert.signature_algorithm_oid.dotted_string
    key_algorithm, key_size, curve = _key_details(cert, key_oid)
    signature_algorithm, signature_hash = _signature_details(cert, sig_oid)
    try:
        spki = _spki_der(der)
    except ValueError:
        spki = b""
    dns, _ = _san(cert)
    try:
        self_signed = cert.issuer == cert.subject
    except Exception:
        self_signed = False
    serial = cert.serial_number
    return CertInfo(
        position=position,
        subject=_name(cert.subject),
        issuer=_name(cert.issuer),
        issuer_org=_org(cert.issuer),
        serial_hex=(f"{serial:x}" if serial >= 0 else f"-{-serial:x}"),
        not_before=utc_timestamp(not_before),
        not_after=utc_timestamp(not_after),
        lifetime_days=(not_after - not_before).days,
        days_remaining=(not_after - now).days,
        key_algorithm=key_algorithm,
        key_size=key_size,
        curve=curve,
        key_oid=key_oid,
        signature_algorithm=signature_algorithm,
        signature_oid=sig_oid,
        signature_hash=signature_hash,
        sha256_fingerprint=hashlib.sha256(der).hexdigest(),
        spki_sha256=hashlib.sha256(spki).hexdigest() if spki else "",
        is_ca=_is_ca(cert),
        self_signed=self_signed,
        san_dns=dns,
    )


# --------------------------------------------------------------------------- hostname
def _dns_match(pattern: str, host: str) -> bool:
    pattern = pattern.strip().rstrip(".").lower()
    if not pattern:
        return False
    if pattern == host:
        return True
    if not pattern.startswith("*."):
        return False
    suffix = pattern[2:]
    if "*" in suffix or suffix.count(".") < 1:  # no "*.com", no nested wildcards
        return False
    head, sep, rest = host.partition(".")
    return bool(sep) and bool(head) and rest == suffix


def hostname_matches(der: bytes, host: str) -> bool | None:
    """RFC 6125 check of ``host`` against the leaf's subjectAltName (no CN fallback)."""
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return None
    dns, ips = _san(cert)
    ip = parse_ip(host)
    if ip is not None:
        return any(_same_ip(candidate, str(ip)) for candidate in ips)
    name = host.strip().rstrip(".").lower()
    return any(_dns_match(pattern, name) for pattern in dns)


def _same_ip(a: str, b: str) -> bool:
    try:
        return ip_address(a) == ip_address(b)
    except ValueError:
        return False


# --------------------------------------------------------------------------- fetching
def _chain_from(tls: ssl.SSLSocket, verified: bool) -> tuple[list[bytes], str]:
    getter = getattr(tls, "get_verified_chain" if verified else "get_unverified_chain", None)
    if getter is not None:
        try:
            raw = getter() or []
            chain = [c if isinstance(c, bytes) else c.public_bytes(ssl.ENCODING_DER) for c in raw]
            if chain:
                return chain[:MAX_CHAIN], "verified" if verified else "unverified"
        except Exception:  # noqa: S110 - older/odd builds: fall back to the leaf below
            pass
    leaf = tls.getpeercert(binary_form=True)
    return ([leaf] if leaf else []), "leaf_only"


def _handshake(
    target: ResolvedTarget,
    host: str,
    options: ScanOptions,
    ctx: ssl.SSLContext,
    gate: ConnectionGate,
    verified: bool,
    port: int | None,
) -> tuple[list[bytes], str, str | None, str | None]:
    with gate.slot() as left:
        timeout = min(options.timeout_s, left)
        deadline = time.monotonic() + timeout
        sock = open_tcp(target, timeout, options.ip_policy, port=port)
        try:
            with SocketWatchdog(sock, deadline):
                sni = None if parse_ip(host) is not None else host
                with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                    chain, source = _chain_from(tls, verified)
                    cipher = tls.cipher()
                    return chain, source, tls.version(), cipher[0] if cipher else None
        finally:
            sock.close()


def _describe_chain(chain: Sequence[bytes], now: datetime) -> tuple[list[CertInfo], list[str]]:
    infos: list[CertInfo] = []
    problems: list[str] = []
    for position, der in enumerate(chain):
        try:
            infos.append(describe_certificate(der, position, now))
        except Exception as exc:  # odd certificates are reported, never fatal
            problems.append(f"certificate {position}: {exc}")
    return infos, problems


def fetch_chain(
    target: ResolvedTarget,
    host: str,
    options: ScanOptions,
    *,
    gate: ConnectionGate | None = None,
    port: int | None = None,
    now: datetime | None = None,
) -> CertResult:
    """Probes #16-17. Never raises on network/TLS errors (they go to ``error``)."""
    gate = gate or ConnectionGate(options.max_parallel)
    now = now or datetime.now(UTC)
    trusted: bool | None = None
    verify_error: str | None = None
    error: str | None = None
    try:
        ctx = make_verified_context(options.ca_file)
    except (OSError, ssl.SSLError) as exc:
        ctx = None
        error = f"could not load CA file: {describe_socket_error(exc)}"
    result: tuple[list[bytes], str, str | None, str | None] | None = None
    if ctx is not None:
        try:
            result = _handshake(target, host, options, ctx, gate, True, port)
            trusted = True
        except ssl.SSLCertVerificationError as exc:
            trusted = False
            verify_error = (getattr(exc, "verify_message", None) or str(exc))[:300]
        except Exception as exc:  # e.g. TLS 1.0-only server: trust stays unknown (None)
            error = f"could not verify the chain ({describe_socket_error(exc)})"
    if result is None:
        try:
            result = _handshake(target, host, options, make_unverified_context(), gate, False, port)
        except Exception as exc:
            error = f"could not read the certificate: {describe_socket_error(exc)}"
            return CertResult(
                trusted=trusted,
                hostname_match=None,
                verify_error=verify_error,
                chain=[],
                chain_source="leaf_only",
                error=error,
            )
    chain_der, source, protocol, cipher = result
    infos, problems = _describe_chain(chain_der, now)
    hostname_match = hostname_matches(chain_der[0], host) if chain_der else None
    if trusted and hostname_match is False and verify_error is None:
        verify_error = f"Hostname mismatch, certificate is not valid for '{host}'."
    if problems:
        error = "; ".join([*([error] if error else []), *problems])[:500]
    return CertResult(
        trusted=trusted,
        hostname_match=hostname_match,
        verify_error=verify_error,
        chain=infos,
        chain_source=source,
        negotiated_protocol=protocol,
        negotiated_cipher=cipher,
        error=error,
    )
