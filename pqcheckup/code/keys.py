"""Key, certificate and keystore detection (IMPLEMENTATION_PLAN.md §6.4).

Detects PEM blocks (any text file), DER files, JKS/JCEKS keystores, PKCS#12 bundles,
``openssh-key-v1`` private keys, PuTTY key files and ``ssh-*`` public-key lines.

Only metadata leaves this module: path, line, PEM label, algorithm, key size or curve, whether the
key is encrypted, a SHA-256 fingerprint of the public key (SPKI DER, or the SSH public blob) and
the certificate expiry. Key objects are dropped as soon as the metadata is read. Key bytes, PEM
bodies and base64 text are NEVER put into a ``KeyMaterial`` or ``Finding``. Passwords are never
guessed: everything is parsed with ``password=None``.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import contextlib
import hashlib
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from pqcheckup import constants
from pqcheckup.code.limits import check_deadline
from pqcheckup.models import (
    Category,
    Confidence,
    Context,
    Finding,
    KeyMaterial,
    Location,
    Severity,
    make_finding_id,
)

__all__ = ["KeyScan", "scan_key_file", "scan_text_for_keys"]

MAX_MATERIALS_PER_FILE = 50
#: DER private keys larger than this are not loaded (RSA-16384 is about 9.4 KiB).
MAX_KEY_DER_BYTES = 16 * 1024
_PEM_WINDOW = 200_000  # an END marker must follow its BEGIN within this many characters
_PQ_ALGS = frozenset(
    {
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "SLH-DSA",
        "Composite-ML-DSA",
    }
)
_KEX_ALGS = frozenset({"X25519", "X448", "DH"})
_SIG_ALGS = frozenset({"Ed25519", "Ed448", "DSA", "secp256k1"})
_CURVE_NAMES = {
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "secp256k1": "secp256k1",
    "nistp256": "P-256",
    "nistp384": "P-384",
    "nistp521": "P-521",
}
_PEM_BEGIN = re.compile(r"-----BEGIN (?P<label>[A-Z0-9][A-Z0-9 ]{0,60}[A-Z0-9])-----")
_PEM_END = re.compile(r"-----END (?P<label>[A-Z0-9][A-Z0-9 ]{0,60}[A-Z0-9])-----")
_PRIVATE_LABELS = frozenset({"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"})
_SSH_PUB = re.compile(
    r"(?:^|(?<=[\s\"',=:]))(?P<type>ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448"
    r"|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com"
    r"|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-mldsa[a-z0-9-]{0,30}) "
    r"(?P<blob>AAAA[A-Za-z0-9+/]{16,16000}={0,3})"
)
_PUTTY = re.compile(
    r"(?m)^PuTTY-User-Key-File-(?P<ver>[23]): (?P<type>[A-Za-z0-9@.-]{1,60})\s{0,4}$"
)
_PUTTY_ENC = re.compile(r"(?m)^Encryption: (?P<enc>[A-Za-z0-9-]{1,40})\s{0,4}$")
_PUTTY_PUB = re.compile(r"(?m)^Public-Lines: (?P<n>\d{1,4})\s{0,4}$")
_B64_CHARS = re.compile(r"[^A-Za-z0-9+/=]")
#: The smallest real key body (Ed25519/X25519 PKCS#8) is 64 base64 characters.
_MIN_KEY_B64 = 60
_CONCAT_HEAD = re.compile(r"^\+\s{0,10}(?=[\"'])")
_CONCAT_TAIL = re.compile(r"(?<=[\"'])\s{0,10}\+$")


@dataclass
class KeyScan:
    materials: list[KeyMaterial]
    findings: list[Finding]


@dataclass
class _Meta:
    """Internal metadata for one key object; never holds key bytes."""

    algorithm: str | None = None
    key_size: int | None = None
    curve: str | None = None
    fingerprint: str | None = None
    sig_hash: str | None = None
    not_after: str | None = None
    self_signed: bool = False


# ------------------------------------------------------------------------------- tiny DER reader
def _der_tlv(buf: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, value_start, value_end) of the TLV at ``pos``; raises ValueError when malformed."""
    if pos + 2 > len(buf):
        raise ValueError("truncated")
    tag = buf[pos]
    first = buf[pos + 1]
    if first < 0x80:
        start, length = pos + 2, first
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or pos + 2 + n > len(buf):
            raise ValueError("bad length")
        length = int.from_bytes(buf[pos + 2 : pos + 2 + n], "big")
        start = pos + 2 + n
    if start + length > len(buf):
        raise ValueError("truncated value")
    return tag, start, start + length


def _decode_oid(body: bytes) -> str:
    if not body:
        raise ValueError("empty oid")
    first = body[0]
    arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    value = 0
    for b in body[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(value)
            value = 0
    return ".".join(str(a) for a in arcs)


def _algorithm_identifier(buf: bytes, pos: int) -> tuple[str, str | None]:
    """(algorithm OID, parameter OID or None) from an AlgorithmIdentifier SEQUENCE at ``pos``."""
    tag, start, end = _der_tlv(buf, pos)
    if tag != 0x30:
        raise ValueError("not a sequence")
    otag, ostart, oend = _der_tlv(buf, start)
    if otag != 0x06:
        raise ValueError("no oid")
    oid = _decode_oid(buf[ostart:oend])
    param = None
    if oend < end:
        ptag, pstart, pend = _der_tlv(buf, oend)
        if ptag == 0x06:
            param = _decode_oid(buf[pstart:pend])
    return oid, param


def _spki_oids(spki: bytes) -> tuple[str, str | None]:
    _, start, _ = _der_tlv(spki, 0)
    return _algorithm_identifier(spki, start)


def _pkcs8_oids(der: bytes) -> tuple[str, str | None]:
    _, start, _ = _der_tlv(der, 0)
    vtag, _, vend = _der_tlv(der, start)
    if vtag != 0x02:
        raise ValueError("no version")
    return _algorithm_identifier(der, vend)


def _alg_from_oids(oid: str, param: str | None) -> tuple[str | None, str | None]:
    name = constants.KEY_OIDS.get(oid)
    if name == "EC":
        curve = constants.CURVE_OIDS.get(param or "")
        return ("secp256k1" if curve == "secp256k1" else "ECDSA"), curve
    return name, None


# ------------------------------------------------------------------------------------ key objects
def _public_meta(public_key: object) -> _Meta:
    meta = _Meta()
    try:
        spki = public_key.public_bytes(  # type: ignore[attr-defined]
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except Exception:
        spki = None
    if spki is not None:
        meta.fingerprint = hashlib.sha256(spki).hexdigest()
        with contextlib.suppress(ValueError):
            meta.algorithm, meta.curve = _alg_from_oids(*_spki_oids(spki))
    if isinstance(public_key, rsa.RSAPublicKey):
        meta.algorithm, meta.key_size = "RSA", public_key.key_size
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        curve = _CURVE_NAMES.get(public_key.curve.name, public_key.curve.name)
        meta.algorithm = "secp256k1" if curve == "secp256k1" else "ECDSA"
        meta.key_size, meta.curve = public_key.curve.key_size, curve
    elif meta.algorithm in ("DSA", "DH"):
        # Known from the SPKI OID; touching dsa/dh classes emits deprecation warnings.
        size = getattr(public_key, "key_size", None)
        meta.key_size = size if isinstance(size, int) else None
    return meta


def _private_meta(key: object) -> _Meta:
    return _public_meta(key.public_key())  # type: ignore[attr-defined]


def _private_der_meta(der: bytes) -> tuple[_Meta, bool, bool]:
    """(metadata, encrypted?, parsed?) of a DER private key (PKCS#8, PKCS#1 or SEC1).

    The key is never validated: RSA prime checks take seconds for large moduli, and only the
    public half is needed. Keys larger than ``MAX_KEY_DER_BYTES`` are not loaded at all (their
    algorithm comes from the PKCS#8 OID), and an EncryptedPrivateKeyInfo is recognised from its
    structure, so no password KDF ever runs.
    """
    meta = _Meta()
    try:
        _, start, end = _der_tlv(der, 0)
        first, _, first_end = _der_tlv(der, start)
        second = _der_tlv(der, first_end)[0] if first_end < end else None
    except ValueError:
        return meta, False, False
    if first == 0x30 and second == 0x04:  # SEQUENCE { AlgorithmIdentifier, OCTET STRING }
        return meta, True, True
    if first != 0x02:  # every unencrypted private key form starts with an INTEGER version
        return meta, False, False
    parsed = False
    if len(der) <= MAX_KEY_DER_BYTES:
        try:
            key = serialization.load_der_private_key(
                der, password=None, unsafe_skip_rsa_key_validation=True
            )
        except TypeError:
            return meta, True, True
        except Exception:
            key = None
        if key is not None:
            meta, parsed = _private_meta(key), True
            del key
    if meta.algorithm is None:
        with contextlib.suppress(ValueError):
            meta.algorithm, meta.curve = _alg_from_oids(*_pkcs8_oids(der))
            parsed = parsed or meta.algorithm is not None
    return meta, False, parsed


def _cert_meta(cert: x509.Certificate) -> _Meta:
    meta = _public_meta(cert.public_key())
    if meta.algorithm is None:
        meta.algorithm, meta.curve = _alg_from_oids(
            cert.public_key_algorithm_oid.dotted_string, None
        )
    sig_oid = cert.signature_algorithm_oid.dotted_string
    meta.sig_hash = constants.SIG_HASH_OIDS.get(sig_oid)
    if meta.sig_hash is None:
        try:
            h = cert.signature_hash_algorithm
            meta.sig_hash = (
                {"md5": "MD5", "sha1": "SHA-1"}.get(h.name, h.name.upper()) if h else None
            )
        except Exception:
            meta.sig_hash = None
    meta.not_after = cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    meta.self_signed = cert.issuer == cert.subject
    return meta


def _safe_cert_public(cert: x509.Certificate) -> _Meta:
    try:
        return _cert_meta(cert)
    except Exception:
        meta = _Meta()
        meta.algorithm, meta.curve = _alg_from_oids(
            cert.public_key_algorithm_oid.dotted_string, None
        )
        meta.not_after = cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        meta.sig_hash = constants.SIG_HASH_OIDS.get(cert.signature_algorithm_oid.dotted_string)
        meta.self_signed = cert.issuer == cert.subject
        return meta


# ------------------------------------------------------------------------------- SSH wire format
def _ssh_strings(blob: bytes) -> Iterator[bytes]:
    pos = 0
    while pos + 4 <= len(blob):
        (n,) = struct.unpack(">I", blob[pos : pos + 4])
        if pos + 4 + n > len(blob):
            raise ValueError("truncated ssh string")
        yield blob[pos + 4 : pos + 4 + n]
        pos += 4 + n


def _ssh_algorithm(key_type: str) -> str | None:
    if key_type in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
        return "RSA"
    if key_type == "ssh-dss":
        return "DSA"
    if key_type.startswith(("ecdsa-sha2-", "sk-ecdsa-sha2-")):
        return "ECDSA"
    if key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        return "Ed25519"
    if key_type == "ssh-ed448":
        return "Ed448"
    if key_type.startswith(constants.SSH_PQ_HOSTKEY_PREFIX):
        if "ed25519" in key_type or "ed448" in key_type or "nist" in key_type:
            return "Composite-ML-DSA"
        for size in ("44", "65", "87"):
            if f"mldsa{size}" in key_type:
                return f"ML-DSA-{size}"
        return "Composite-ML-DSA"
    return None


def _ssh_blob_meta(blob: bytes) -> tuple[str, _Meta]:
    parts = list(_ssh_strings(blob))
    if not parts:
        raise ValueError("empty ssh key blob")
    key_type = parts[0].decode("ascii", "replace")
    meta = _Meta(algorithm=_ssh_algorithm(key_type), fingerprint=hashlib.sha256(blob).hexdigest())
    if key_type == "ssh-rsa" and len(parts) >= 3:
        meta.key_size = int.from_bytes(parts[2], "big").bit_length()
    elif key_type == "ssh-dss" and len(parts) >= 2:
        meta.key_size = int.from_bytes(parts[1], "big").bit_length()
    elif key_type.startswith(("ecdsa-sha2-", "sk-ecdsa-sha2-")) and len(parts) >= 2:
        meta.curve = _CURVE_NAMES.get(parts[1].decode("ascii", "replace"))
    return key_type, meta


def _openssh_private(body: bytes) -> tuple[str, _Meta, bool]:
    """(key type, metadata from the PUBLIC section, encrypted?) of an openssh-key-v1 blob."""
    magic = b"openssh-key-v1\x00"
    if not body.startswith(magic):
        raise ValueError("not openssh-key-v1")
    rest = body[len(magic) :]
    pos = 0
    fields: list[bytes] = []
    for _ in range(3):  # ciphername, kdfname, kdfoptions
        (n,) = struct.unpack(">I", rest[pos : pos + 4])
        fields.append(rest[pos + 4 : pos + 4 + n])
        pos += 4 + n
    (nkeys,) = struct.unpack(">I", rest[pos : pos + 4])
    pos += 4
    if nkeys < 1:
        raise ValueError("no keys")
    (n,) = struct.unpack(">I", rest[pos : pos + 4])
    pub = rest[pos + 4 : pos + 4 + n]
    key_type, meta = _ssh_blob_meta(pub)
    return key_type, meta, fields[0] != b"none"


# ------------------------------------------------------------------------------------ findings
@dataclass
class _Ctx:
    path: str
    context: Context
    target: str


def _cap(severity: Severity, category: Category, context: Context) -> Severity:
    if context in (Context.PROD, Context.CONFIG, Context.MANIFEST, Context.ENDPOINT):
        return severity
    order = list(constants.SEVERITY_ORDER)
    cap = Severity.MEDIUM if category == Category.SECRET else Severity.LOW
    return severity if order.index(severity.value) <= order.index(cap.value) else cap


def _finding(
    c: _Ctx,
    km: KeyMaterial,
    rule_id: str,
    title: str,
    category: Category,
    severity: Severity,
    message: str,
    remediation: list[str],
    evidence: dict[str, str],
    *,
    confidence: Confidence = Confidence.HIGH,
    algorithm: str | None = None,
) -> Finding:
    ev = {k: v for k, v in evidence.items() if v}
    if km.fingerprint_sha256:
        ev.setdefault("fingerprint_sha256", km.fingerprint_sha256)
    key = km.fingerprint_sha256 or km.label
    return Finding(
        id=make_finding_id(rule_id, c.target, c.path, km.line, key),
        rule_id=rule_id,
        title=title,
        category=category,
        severity=_cap(severity, category, c.context),
        confidence=confidence,
        context=c.context,
        target=c.target,
        location=Location(path=c.path, line=km.line),
        algorithm=algorithm if algorithm is not None else km.algorithm,
        message=message,
        evidence=ev,
        snippet=None,  # never: the line could hold key material
        remediation_ids=remediation,
        tags=["key-material"],
    )


def _alg_label(km: KeyMaterial) -> str:
    alg = km.algorithm or "unknown"
    if km.key_size and alg in ("RSA", "DSA", "DH"):
        return f"{alg}-{km.key_size}"
    if km.curve and alg in ("ECDSA",):
        return f"{alg} {km.curve}"
    return alg


def _assess_algorithm(c: _Ctx, km: KeyMaterial) -> list[Finding]:
    alg = km.algorithm
    if alg is None:
        return []
    label = _alg_label(km)
    ev = {"key_size": str(km.key_size or ""), "curve": km.curve or "", "label": km.label}
    if (alg == "RSA" and km.key_size is not None and km.key_size < 2048) or alg == "DSA":
        if alg == "DSA":
            msg = (
                "DSA keys are deprecated and no longer accepted by modern software. Replace this"
                " key now, then plan the move to ML-DSA."
            )
            rem = ["code.replace_weak_primitive"]
        else:
            msg = (
                f"{label} is too small to be safe even today. Use at least 2048 bits now, then plan"
                " the move to ML-KEM/ML-DSA."
            )
            rem = ["code.rsa_min_size"]
        return [
            _finding(
                c,
                km,
                "KEY-WEAK",
                f"Weak key: {label}",
                Category.WEAK,
                Severity.CRITICAL,
                msg,
                rem,
                ev,
            )
        ]
    if alg in _PQ_ALGS:
        return [
            _finding(
                c,
                km,
                "KEY-PQ",
                f"Post-quantum key: {alg}",
                Category.PQ,
                Severity.INFO,
                f"This {alg} key uses a post-quantum algorithm. No quantum migration is needed.",
                [],
                ev,
            )
        ]
    # SSH keys and signature-only algorithms sign; X25519/X448/DH agree keys; RSA/EC PEM keys
    # could do either, so their role stays unknown.
    if km.kind in ("ssh_private_key", "ssh_public_key") or alg in _SIG_ALGS:
        category = Category.QV_SIG
    elif alg in _KEX_ALGS:
        category = Category.QV_KEX
    else:
        category = Category.QV_UNK
    remediation = (
        ["cert.no_public_pq_yet"] if category == Category.QV_SIG else ["code.kex_to_mlkem"]
    )
    return [
        _finding(
            c,
            km,
            "KEY-QV",
            f"Quantum-vulnerable key: {label}",
            category,
            Severity.LOW,
            f"This {label} key can be broken by a future quantum computer (Shor's algorithm)."
            " Track it in your crypto inventory and plan a move to ML-KEM or ML-DSA.",
            remediation,
            ev,
        )
    ]


def _private_findings(c: _Ctx, km: KeyMaterial, *, confidence: Confidence) -> list[Finding]:
    ev = {"label": km.label}
    if km.encrypted:
        out = [
            _finding(
                c,
                km,
                "KEY-PRIVATE-ENCRYPTED",
                "Encrypted private key committed to the repository",
                Category.SECRET,
                Severity.HIGH,
                "A passphrase-protected private key is stored in the repository. The passphrase is"
                " the only thing protecting it from anyone with read access. Move it to a secret"
                " store and rotate it.",
                ["code.private_key_committed"],
                ev,
                confidence=confidence,
            )
        ]
    else:
        msg = (
            "An unencrypted private key is stored in the repository. Anyone with read access can"
            " impersonate this service. Remove it, rotate the key and rewrite history."
        )
        if km.kind == "pgp_private_key":
            msg = (
                "A PGP private key block is stored in the repository. Even if a passphrase protects"
                " it, it should not live in source control. Remove it and rotate the key."
            )
        out = [
            _finding(
                c,
                km,
                "KEY-PRIVATE-COMMITTED",
                "Private key committed to the repository",
                Category.SECRET,
                Severity.CRITICAL,
                msg,
                ["code.private_key_committed"],
                ev,
                confidence=confidence,
            )
        ]
    return out + _assess_algorithm(c, km)


def _cert_findings(c: _Ctx, km: KeyMaterial, meta: _Meta) -> list[Finding]:
    alg = km.algorithm
    label = _alg_label(km)
    ev = {
        "signature_hash": meta.sig_hash or "",
        "key_size": str(km.key_size or ""),
        "not_after": km.not_after or "",
        "label": km.label,
    }
    weak_hash = meta.sig_hash in ("MD5", "SHA-1") and not meta.self_signed
    weak_key = (alg == "RSA" and (km.key_size or 4096) < 2048) or alg == "DSA"
    if weak_hash or weak_key:
        why = f"signed with {meta.sig_hash}" if weak_hash else f"uses a {label} key"
        return [
            _finding(
                c,
                km,
                "CERT-FILE-WEAK",
                f"Weak certificate: {why}",
                Category.WEAK,
                Severity.CRITICAL,
                f"This certificate {why}, which is breakable today. Replace it with a certificate"
                " that uses at least RSA-2048 or ECDSA P-256 and a SHA-256 signature.",
                ["cert.replace_weak"],
                ev,
            )
        ]
    if alg in _PQ_ALGS:
        return [
            _finding(
                c,
                km,
                "KEY-PQ",
                f"Post-quantum certificate: {alg}",
                Category.PQ,
                Severity.INFO,
                f"This certificate uses {alg}, a post-quantum signature algorithm.",
                [],
                ev,
            )
        ]
    if alg is None:
        return []
    return [
        _finding(
            c,
            km,
            "CERT-FILE-QV-SIG",
            f"Certificate with a quantum-vulnerable key: {label}",
            Category.QV_SIG,
            Severity.LOW,
            f"This certificate relies on {label}, which a future quantum computer could forge."
            " Public CAs do not issue post-quantum certificates yet; track its expiry and renew"
            " with a PQ certificate when they become available.",
            ["cert.no_public_pq_yet"],
            ev,
        )
    ]


# ------------------------------------------------------------------------------------ PEM handling
class _LineCounter:
    """1-based line numbers for increasing offsets: linear over one pass, no index kept."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.line = 1

    def __call__(self, pos: int) -> int:
        if pos < self.pos:  # not expected; restart rather than miscount
            self.pos, self.line = 0, 1
        self.line += self.text.count("\n", self.pos, pos)
        self.pos = pos
        return self.line


def _pem_b64(body: str) -> str:
    """The base64 text of a PEM body, tolerating quoted/escaped lines from source code."""
    lines = []
    for raw in body.replace("\\n", "\n").replace("\\r", "").split("\n"):
        # Drop string-concatenation operators next to a quote ("..." + / + "..."), never a bare
        # "+", which is a base64 character.
        ln = _CONCAT_TAIL.sub("", _CONCAT_HEAD.sub("", raw.strip()))
        ln = ln.strip("\"',;").strip()
        if not ln or ":" in ln:  # skip RFC 1421 headers (Proc-Type, DEK-Info)
            continue
        lines.append(_B64_CHARS.sub("", ln))
    return "".join(lines)


def _iter_pem(text: str) -> Iterator[tuple[str, int, int, str]]:
    """(label, begin offset, end offset, body) for each PEM block.

    END markers are indexed once per label, so a file full of unmatched BEGIN markers costs one
    pass instead of a forward search per marker.
    """
    ends: dict[str, list[int]] = {}
    for e in _PEM_END.finditer(text):
        ends.setdefault(e["label"], []).append(e.start())
    pos = 0
    while True:
        m = _PEM_BEGIN.search(text, pos)
        if m is None:
            return
        label = m["label"]
        found = ends.get(label, [])
        i = bisect.bisect_left(found, m.end())
        if i == len(found) or found[i] > m.end() + _PEM_WINDOW:
            yield label, m.start(), m.end(), ""
            pos = m.end()
            continue
        end = found[i]
        stop = end + len(label) + 14  # len("-----END ") + len("-----")
        yield label, m.start(), stop, text[m.end() : end]
        pos = stop


def _pem_material(c: _Ctx, label: str, line: int, body: str) -> tuple[KeyMaterial, _Meta] | None:
    b64 = _pem_b64(body)
    if len(b64) < _MIN_KEY_B64:
        # Marker constants ("-----BEGIN ... KEY-----" in parsers) and templates that splice a
        # variable between the markers hold no key.
        return None
    try:
        der: bytes | None = base64.b64decode(b64, validate=False)
    except (binascii.Error, ValueError):
        der = None
    encrypted_header = "ENCRYPTED" in body and "Proc-Type" in body
    meta = _Meta()
    if label in _PRIVATE_LABELS or label == "ENCRYPTED PRIVATE KEY":
        kind = "private_key"
        encrypted: bool | None = label == "ENCRYPTED PRIVATE KEY" or encrypted_header
        if not encrypted and der:
            meta, encrypted, _ = _private_der_meta(der)
        if meta.algorithm is None:
            meta.algorithm = {
                "RSA PRIVATE KEY": "RSA",
                "EC PRIVATE KEY": "ECDSA",
                "DSA PRIVATE KEY": "DSA",
            }.get(label)
        km = KeyMaterial(
            path=c.path,
            line=line,
            kind=kind,
            label=label,
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            encrypted=encrypted,
            fingerprint_sha256=meta.fingerprint,
        )
        return km, meta
    if label == "OPENSSH PRIVATE KEY":
        encrypted = None
        if der:
            try:
                _, meta, encrypted = _openssh_private(der)
            except (ValueError, struct.error):
                meta = _Meta()
        km = KeyMaterial(
            path=c.path,
            line=line,
            kind="ssh_private_key",
            label=label,
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            encrypted=encrypted,
            fingerprint_sha256=meta.fingerprint,
        )
        return km, meta
    if label == "PGP PRIVATE KEY BLOCK":
        km = KeyMaterial(path=c.path, line=line, kind="pgp_private_key", label=label)
        return km, meta
    if label in ("PUBLIC KEY", "RSA PUBLIC KEY") and der:
        try:
            if label == "RSA PUBLIC KEY":
                pub = serialization.load_der_public_key(_wrap_pkcs1_public(der))
            else:
                pub = serialization.load_der_public_key(der)
            meta = _public_meta(pub)
            del pub
        except Exception:
            try:
                meta.algorithm, meta.curve = _alg_from_oids(*_spki_oids(der))
            except ValueError:
                return None
        km = KeyMaterial(
            path=c.path,
            line=line,
            kind="public_key",
            label=label,
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            fingerprint_sha256=meta.fingerprint,
        )
        return km, meta
    if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE") and der:
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            return None
        meta = _safe_cert_public(cert)
        del cert
        km = KeyMaterial(
            path=c.path,
            line=line,
            kind="certificate",
            label=label,
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            fingerprint_sha256=meta.fingerprint,
            not_after=meta.not_after,
        )
        return km, meta
    if label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST") and der:
        try:
            csr = x509.load_der_x509_csr(der)
            meta = _public_meta(csr.public_key())
            del csr
        except Exception:
            return None
        km = KeyMaterial(
            path=c.path,
            line=line,
            kind="csr",
            label=label,
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            fingerprint_sha256=meta.fingerprint,
        )
        return km, meta
    return None


def _wrap_pkcs1_public(pkcs1: bytes) -> bytes:
    """Wrap a PKCS#1 RSAPublicKey in a SubjectPublicKeyInfo."""

    def tlv(tag: int, value: bytes) -> bytes:
        n = len(value)
        if n < 0x80:
            length = bytes([n])
        else:
            body = n.to_bytes((n.bit_length() + 7) // 8, "big")
            length = bytes([0x80 | len(body)]) + body
        return bytes([tag]) + length + value

    alg = bytes.fromhex("300d06092a864886f70d0101010500")
    return tlv(0x30, alg + tlv(0x03, b"\x00" + pkcs1))


def _findings_for(c: _Ctx, km: KeyMaterial, meta: _Meta) -> list[Finding]:
    if km.kind in ("private_key", "ssh_private_key"):
        return _private_findings(c, km, confidence=Confidence.HIGH)
    if km.kind == "pgp_private_key":
        return _private_findings(c, km, confidence=Confidence.MEDIUM)
    if km.kind == "certificate":
        return _cert_findings(c, km, meta)
    if km.kind == "keystore":
        return [
            _finding(
                c,
                km,
                "KEYSTORE-PRESENT",
                f"Keystore committed to the repository ({km.label})",
                Category.SECRET,
                Severity.MEDIUM,
                "A keystore file is stored in the repository. We could not read its contents"
                " without a password (and never guess one). Keystores usually hold private keys:"
                " move it to a secret store.",
                ["code.private_key_committed"],
                {"label": km.label},
            )
        ]
    return _assess_algorithm(c, km)


def _add(scan: KeyScan, c: _Ctx, km: KeyMaterial, meta: _Meta) -> None:
    if len(scan.materials) >= MAX_MATERIALS_PER_FILE:
        return
    scan.materials.append(km)
    scan.findings.extend(_findings_for(c, km, meta))


def scan_text_for_keys(
    rel_path: str,
    text: str,
    *,
    context: Context,
    target: str,
    ssh_public_lines: bool = True,
    deadline: float | None = None,
) -> KeyScan:
    """PEM blocks, PuTTY keys and (optionally) ``ssh-*`` public-key lines in a text file.

    Stops at ``MAX_MATERIALS_PER_FILE`` before parsing more, and raises ``DeadlineReached`` once
    ``deadline`` (a ``time.monotonic()`` value) has passed.
    """
    c = _Ctx(rel_path, context, target)
    scan = KeyScan([], [])
    if "-----BEGIN " in text:
        line_of = _LineCounter(text)
        for label, start, _end, body in _iter_pem(text):
            if len(scan.materials) >= MAX_MATERIALS_PER_FILE:
                return scan
            check_deadline(deadline)
            got = _pem_material(c, label, line_of(start), body)
            if got is not None:
                _add(scan, c, *got)
    if "PuTTY-User-Key-File-" in text and len(scan.materials) < MAX_MATERIALS_PER_FILE:
        _putty(scan, c, text)
    if ssh_public_lines and " AAAA" in text:
        line_of = _LineCounter(text)
        for m in _SSH_PUB.finditer(text):
            if len(scan.materials) >= MAX_MATERIALS_PER_FILE:
                return scan
            check_deadline(deadline)
            try:
                blob = base64.b64decode(m["blob"], validate=True)
                key_type, meta = _ssh_blob_meta(blob)
            except (binascii.Error, ValueError, struct.error):
                continue
            if key_type != m["type"]:
                continue
            km = KeyMaterial(
                path=rel_path,
                line=line_of(m.start()),
                kind="ssh_public_key",
                label=key_type,
                algorithm=meta.algorithm,
                key_size=meta.key_size,
                curve=meta.curve,
                fingerprint_sha256=meta.fingerprint,
            )
            _add(scan, c, km, meta)
    return scan


def _putty(scan: KeyScan, c: _Ctx, text: str) -> None:
    head = _PUTTY.search(text)
    if head is None:
        return
    enc = _PUTTY_ENC.search(text)
    encrypted = bool(enc and enc["enc"] != "none")
    meta = _Meta(algorithm=_ssh_algorithm(head["type"]))
    pub = _PUTTY_PUB.search(text)
    if pub:
        lines = text[pub.end() : pub.end() + 20_000].lstrip("\r\n").split("\n")[: int(pub["n"])]
        with contextlib.suppress(binascii.Error, ValueError, struct.error):
            _, meta = _ssh_blob_meta(base64.b64decode("".join(s.strip() for s in lines)))
    km = KeyMaterial(
        path=c.path,
        line=text.count("\n", 0, head.start()) + 1,
        kind="ssh_private_key",
        label=f"PuTTY-User-Key-File-{head['ver']}",
        algorithm=meta.algorithm,
        key_size=meta.key_size,
        curve=meta.curve,
        encrypted=encrypted,
        fingerprint_sha256=meta.fingerprint,
    )
    _add(scan, c, km, meta)


# ------------------------------------------------------------------------------------ PKCS#12
# Parsed here rather than with cryptography's loader, which validates RSA keys (seconds for large
# moduli) and runs the file's own MAC/PBE iteration counts. Nothing is decrypted; a bag that is
# encrypted only tells us that the file holds secrets we cannot read.
_OID_P7_DATA = "1.2.840.113549.1.7.1"
_OID_KEY_BAG = "1.2.840.113549.1.12.10.1.1"
_OID_SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
_OID_CERT_BAG = "1.2.840.113549.1.12.10.1.3"
_OID_X509_CERT = "1.2.840.113549.1.9.22.1"
_MAX_P12_ITEMS = 64


def _tlvs(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out: list[tuple[int, int, int]] = []
    pos = start
    while pos < end and len(out) < _MAX_P12_ITEMS:
        tag, s, e = _der_tlv(buf, pos)
        if e > end:
            raise ValueError("element overruns its parent")
        out.append((tag, s, e))
        pos = e
    return out


def _oid_at(buf: bytes, tlv: tuple[int, int, int]) -> str:
    tag, s, e = tlv
    if tag != 0x06:
        raise ValueError("expected an OID")
    return _decode_oid(buf[s:e])


def _explicit_octets(buf: bytes, tlv: tuple[int, int, int]) -> bytes:
    """The OCTET STRING inside an ``[0] EXPLICIT`` wrapper."""
    tag, s, e = tlv
    if tag != 0xA0:
        raise ValueError("expected [0]")
    inner, s2, e2 = _der_tlv(buf, s)
    if inner != 0x04 or e2 > e:
        raise ValueError("expected an OCTET STRING")
    return buf[s2:e2]


def _p12_contents(data: bytes) -> tuple[list[bytes], list[bytes], bool]:
    """(unencrypted PKCS#8 keys, DER certificates, has encrypted parts?) of a PFX."""
    _, s, e = _der_tlv(data, 0)
    pfx = _tlvs(data, s, e)
    if len(pfx) < 2 or pfx[0][0] != 0x02 or pfx[1][0] != 0x30:
        raise ValueError("not a PFX")
    ci = _tlvs(data, pfx[1][1], pfx[1][2])
    if _oid_at(data, ci[0]) != _OID_P7_DATA or len(ci) < 2:
        raise ValueError("authSafe is not data")  # public-key integrity mode: not supported
    auth = _explicit_octets(data, ci[1])
    keys: list[bytes] = []
    certs: list[bytes] = []
    encrypted = False
    _, s, e = _der_tlv(auth, 0)
    for _, cs, ce in _tlvs(auth, s, e):
        content = _tlvs(auth, cs, ce)
        if _oid_at(auth, content[0]) != _OID_P7_DATA or len(content) < 2:
            encrypted = True  # encryptedData / envelopedData: needs the password
            continue
        bags = _explicit_octets(auth, content[1])
        _, bs, be = _der_tlv(bags, 0)
        for _, gs, ge in _tlvs(bags, bs, be):
            bag = _tlvs(bags, gs, ge)
            bag_id = _oid_at(bags, bag[0])
            if len(bag) < 2 or bag[1][0] != 0xA0:
                continue
            _, vs, ve = _der_tlv(bags, bag[1][1])
            if bag_id == _OID_KEY_BAG:
                keys.append(bags[bag[1][1] : ve])
            elif bag_id == _OID_SHROUDED_KEY_BAG:
                encrypted = True
            elif bag_id == _OID_CERT_BAG:
                cert_bag = _tlvs(bags, vs, ve)
                if _oid_at(bags, cert_bag[0]) == _OID_X509_CERT and len(cert_bag) > 1:
                    certs.append(_explicit_octets(bags, cert_bag[1]))
    return keys, certs, encrypted


def _scan_p12(scan: KeyScan, c: _Ctx, data: bytes) -> None:
    try:
        keys, certs, encrypted = _p12_contents(data)
    except (ValueError, IndexError):
        keys, certs, encrypted = [], [], True
    if encrypted or not (keys or certs):
        km = KeyMaterial(path=c.path, line=None, kind="keystore", label="PKCS12", encrypted=True)
        _add(scan, c, km, _Meta())
    for der in keys:
        meta, _, _ = _private_der_meta(der)
        km = KeyMaterial(
            path=c.path,
            line=None,
            kind="private_key",
            label="PKCS12",
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            encrypted=False,
            fingerprint_sha256=meta.fingerprint,
        )
        _add(scan, c, km, meta)
    for der in certs:
        try:
            meta = _safe_cert_public(x509.load_der_x509_certificate(der))
        except ValueError:
            continue
        km = KeyMaterial(
            path=c.path,
            line=None,
            kind="certificate",
            label="PKCS12",
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            fingerprint_sha256=meta.fingerprint,
            not_after=meta.not_after,
        )
        _add(scan, c, km, meta)


# ------------------------------------------------------------------------------------ binary files
def _scan_binary(scan: KeyScan, c: _Ctx, data: bytes, ext: str) -> None:
    if data[:4] == b"\xfe\xed\xfe\xed" or data[:4] == b"\xce\xce\xce\xce":
        label = "JKS" if data[:4] == b"\xfe\xed\xfe\xed" else "JCEKS"
        km = KeyMaterial(path=c.path, line=None, kind="keystore", label=label, encrypted=True)
        _add(scan, c, km, _Meta())
        return
    if ext in (".p12", ".pfx"):
        _scan_p12(scan, c, data)
        return
    if _looks_der(data):
        _scan_der(scan, c, data)


def _looks_der(data: bytes) -> bool:
    """A DER SEQUENCE spanning the file (short-form length) or a long-form length."""
    if len(data) < 4 or data[0] != 0x30:
        return False
    if data[1] < 0x80:
        return data[1] + 2 == len(data)
    return 0x81 <= data[1] <= 0x84


def _scan_der(scan: KeyScan, c: _Ctx, data: bytes) -> None:
    try:
        cert = x509.load_der_x509_certificate(data)
    except ValueError:
        cert = None
    if cert is not None:
        meta = _safe_cert_public(cert)
        km = KeyMaterial(
            path=c.path,
            line=None,
            kind="certificate",
            label="DER CERTIFICATE",
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            fingerprint_sha256=meta.fingerprint,
            not_after=meta.not_after,
        )
        _add(scan, c, km, meta)
        return
    meta, encrypted, parsed = _private_der_meta(data)
    if encrypted:
        km = KeyMaterial(
            path=c.path,
            line=None,
            kind="private_key",
            label="DER ENCRYPTED PRIVATE KEY",
            encrypted=True,
        )
        _add(scan, c, km, _Meta())
        return
    if parsed:
        km = KeyMaterial(
            path=c.path,
            line=None,
            kind="private_key",
            label="DER PRIVATE KEY",
            algorithm=meta.algorithm,
            key_size=meta.key_size,
            curve=meta.curve,
            encrypted=False,
            fingerprint_sha256=meta.fingerprint,
        )
        _add(scan, c, km, meta)
        return
    try:
        pub = serialization.load_der_public_key(data)
        meta = _public_meta(pub)
        del pub
    except Exception:
        return
    km = KeyMaterial(
        path=c.path,
        line=None,
        kind="public_key",
        label="DER PUBLIC KEY",
        algorithm=meta.algorithm,
        key_size=meta.key_size,
        curve=meta.curve,
        fingerprint_sha256=meta.fingerprint,
    )
    _add(scan, c, km, meta)


def scan_key_file(
    rel_path: str,
    data: bytes,
    *,
    ext: str,
    context: Context,
    target: str,
    deadline: float | None = None,
) -> KeyScan:
    """Scan a file whose name says it holds keys, certificates or a keystore."""
    c = _Ctx(rel_path, context, target)
    scan = KeyScan([], [])
    head = data[:8192]
    if (
        b"\x00" in head
        or data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce")
        or _looks_der(data)
        or ext in (".p12", ".pfx")
    ):
        _scan_binary(scan, c, data, ext)
        return scan
    text = data.decode("utf-8", errors="replace")
    return scan_text_for_keys(rel_path, text, context=context, target=target, deadline=deadline)
