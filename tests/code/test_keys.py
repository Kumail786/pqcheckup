"""Keys, certificates and keystores (IMPLEMENTATION_PLAN.md §6.4).

All key material is generated at test time into ``tmp_path``; nothing is committed. The leak test
checks that no 40-character run of any PEM body appears in the serialized result.
"""

from __future__ import annotations

import base64
import os
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.serialization import pkcs12

from pqcheckup import serialization
from pqcheckup.code.engine import scan_code
from pqcheckup.code.keys import scan_key_file, scan_text_for_keys
from pqcheckup.code.sources import open_directory
from pqcheckup.models import Category, CodeScanResult, Context, ScanOptions, Severity
from tests.helpers.pki import generate_key, make_ca, make_cert


def _pkcs8(key, password: bytes | None = None) -> bytes:
    enc = ser.BestAvailableEncryption(password) if password else ser.NoEncryption()
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, enc)


def _ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _encrypted_openssh(public_blob: bytes) -> bytes:
    """An openssh-key-v1 file with an aes256-ctr cipher and a random (fake) private section."""
    blob = (
        b"openssh-key-v1\x00"
        + _ssh_string(b"aes256-ctr")
        + _ssh_string(b"bcrypt")
        + _ssh_string(os.urandom(24))
        + struct.pack(">I", 1)
        + _ssh_string(public_blob)
        + _ssh_string(os.urandom(160))
    )
    b64 = base64.b64encode(blob).decode()
    body = "\n".join(b64[i : i + 70] for i in range(0, len(b64), 70))
    return (
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n".encode()
    )


def _scan(root: Path, files: dict[str, bytes | str]) -> CodeScanResult:
    for rel, data in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
    with open_directory(root) as source:
        return scan_code(source, ScanOptions())


def _by_path(result: CodeScanResult) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for f in result.findings:
        out.setdefault(f.location.path, set()).add(f.rule_id)
    return out


@pytest.fixture
def key_tree(tmp_path: Path) -> tuple[CodeScanResult, list[bytes]]:
    rsa2048, rsa1024 = generate_key("rsa-2048"), generate_key("rsa-1024")
    ec256, ed, ml = generate_key("ec-p256"), generate_key("ed25519"), generate_key("mldsa65")
    ca = make_ca("rsa-2048")
    sha1_cert, _ = make_cert(ca, "legacy.example", key="rsa-2048", sig_hash="sha1")
    ec_cert, _ = make_cert(ca, "modern.example", key="ec-p256")
    ssh_pub = ed.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH)
    pems = [
        _pkcs8(rsa2048),
        rsa1024.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()
        ),
        _pkcs8(ml),
        _pkcs8(ec256),
        ed.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()),
    ]
    files: dict[str, bytes | str] = {
        "deploy/server.key": pems[0],
        "deploy/weak_rsa.pem": pems[1],
        "deploy/mldsa.pem": pems[2],
        "deploy/id_ed25519": pems[4],
        "deploy/id_ed25519.pub": ssh_pub + b" ci@build\n",
        "deploy/id_enc": _encrypted_openssh(base64.b64decode(ssh_pub.split()[1])),
        "deploy/enc.pem": _pkcs8(ec256, b"pw"),
        "deploy/pub.der": ec256.public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
        ),
        "deploy/key.der": rsa2048.private_bytes(
            ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()
        ),
        "deploy/legacy.crt": sha1_cert,
        "deploy/modern.crt": ec_cert,
        "deploy/ca.pem": ca[0],
        "deploy/bundle.p12": pkcs12.serialize_key_and_certificates(
            b"x", ec256, None, None, ser.BestAvailableEncryption(b"pw")
        ),
        "deploy/open.p12": pkcs12.serialize_key_and_certificates(
            b"x", ec256, None, None, ser.NoEncryption()
        ),
        "deploy/store.jks": b"\xfe\xed\xfe\xed" + os.urandom(64),
        "deploy/store.jceks": b"\xce\xce\xce\xce" + os.urandom(64),
        "src/settings.py": "SIGNING_KEY = '''" + pems[3].decode() + "'''\n",
        "src/keys.js": "const k = "
        + " +\n".join(f'"{ln}\\n"' for ln in pems[3].decode().splitlines())
        + ";\n",
        "tests/fixtures/client.pem": pems[3],
    }
    return _scan(tmp_path, files), pems


def test_private_keys_are_reported(key_tree: tuple[CodeScanResult, list[bytes]]) -> None:
    result, _ = key_tree
    rules = _by_path(result)
    for path in ("deploy/server.key", "deploy/id_ed25519", "deploy/key.der", "src/settings.py"):
        assert "KEY-PRIVATE-COMMITTED" in rules[path], path
    assert "KEY-PRIVATE-COMMITTED" in rules["src/keys.js"], "quoted, concatenated PEM in JS"
    assert "KEY-PRIVATE-ENCRYPTED" in rules["deploy/enc.pem"]
    assert "KEY-PRIVATE-ENCRYPTED" in rules["deploy/id_enc"]
    assert "KEY-PRIVATE-COMMITTED" not in rules["deploy/id_enc"]


def test_key_metadata(key_tree: tuple[CodeScanResult, list[bytes]]) -> None:
    result, _ = key_tree
    meta = {(k.path, k.kind): k for k in result.key_material}
    server = meta[("deploy/server.key", "private_key")]
    assert (server.algorithm, server.key_size, server.encrypted) == ("RSA", 2048, False)
    assert server.fingerprint_sha256 and len(server.fingerprint_sha256) == 64
    assert meta[("deploy/mldsa.pem", "private_key")].algorithm == "ML-DSA-65"
    assert meta[("deploy/id_ed25519", "ssh_private_key")].algorithm == "Ed25519"
    enc_ssh = meta[("deploy/id_enc", "ssh_private_key")]
    assert (enc_ssh.algorithm, enc_ssh.encrypted) == ("Ed25519", True)
    pub = meta[("deploy/pub.der", "public_key")]
    assert (pub.algorithm, pub.curve) == ("ECDSA", "P-256")
    assert meta[("deploy/id_ed25519.pub", "ssh_public_key")].algorithm == "Ed25519"
    cert = meta[("deploy/legacy.crt", "certificate")]
    assert cert.algorithm == "RSA" and cert.not_after
    # The same public key gives the same fingerprint in every format.
    assert meta[("deploy/key.der", "private_key")].fingerprint_sha256 == server.fingerprint_sha256


def test_weak_and_pq_keys(key_tree: tuple[CodeScanResult, list[bytes]]) -> None:
    result, _ = key_tree
    by_rule = {(f.location.path, f.rule_id): f for f in result.findings}
    weak = by_rule[("deploy/weak_rsa.pem", "KEY-WEAK")]
    assert weak.severity == Severity.CRITICAL and weak.category == Category.WEAK
    assert weak.title == "Weak key: RSA-1024"
    assert weak.remediation_ids == ["code.rsa_min_size"]
    pq = by_rule[("deploy/mldsa.pem", "KEY-PQ")]
    assert pq.severity == Severity.INFO and pq.category == Category.PQ
    qv = by_rule[("deploy/server.key", "KEY-QV")]
    assert qv.severity == Severity.LOW and qv.algorithm == "RSA"
    assert by_rule[("deploy/id_ed25519.pub", "KEY-QV")].category == Category.QV_SIG


def test_certificates(key_tree: tuple[CodeScanResult, list[bytes]]) -> None:
    result, _ = key_tree
    rules = _by_path(result)
    assert "CERT-FILE-WEAK" in rules["deploy/legacy.crt"]
    assert "CERT-FILE-WEAK" not in rules["deploy/modern.crt"]
    assert "CERT-FILE-QV-SIG" in rules["deploy/modern.crt"]
    weak = next(f for f in result.findings if f.rule_id == "CERT-FILE-WEAK")
    assert weak.evidence["signature_hash"] == "SHA-1"
    assert weak.remediation_ids[0] == "cert.replace_weak"


def test_keystores(key_tree: tuple[CodeScanResult, list[bytes]]) -> None:
    result, _ = key_tree
    rules = _by_path(result)
    for path in ("deploy/bundle.p12", "deploy/store.jks", "deploy/store.jceks"):
        assert rules[path] == {"KEYSTORE-PRESENT"}, path
    assert "KEY-PRIVATE-COMMITTED" in rules["deploy/open.p12"]


def test_test_paths_are_capped(key_tree: tuple[CodeScanResult, list[bytes]]) -> None:
    result, _ = key_tree
    f = next(
        f
        for f in result.findings
        if f.location.path == "tests/fixtures/client.pem" and f.rule_id == "KEY-PRIVATE-COMMITTED"
    )
    assert f.context == Context.TEST and f.severity == Severity.MEDIUM


def test_no_key_bytes_leak(key_tree: tuple[CodeScanResult, list[bytes]]) -> None:
    result, pems = key_tree
    dumped = serialization.dumps(result)
    for pem in pems:
        body = "".join(pem.decode().strip().splitlines()[1:-1])
        assert len(body) > 40
        for i in range(len(body) - 40):
            assert body[i : i + 40] not in dumped
    assert "BEGIN" not in dumped.replace("BEGIN_", "")
    for f in result.findings:
        assert f.snippet is None or "PRIVATE KEY" not in f.snippet


def test_no_leak_even_with_snippets_from_code_rules(tmp_path: Path) -> None:
    pem = _pkcs8(generate_key("ec-p256")).decode()
    one_line = pem.replace("\n", "\\n")
    src = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        f'KEY = "{one_line}"; k = rsa.generate_private_key(65537, 1024)\n'
    )
    result = _scan(tmp_path, {"app.py": src})
    dumped = serialization.dumps(result)
    body = "".join(pem.strip().splitlines()[1:-1])
    assert not any(body[i : i + 40] in dumped for i in range(len(body) - 40))
    assert {f.rule_id for f in result.findings} >= {"KEY-PRIVATE-COMMITTED", "PY-RSA-KEYGEN"}


def test_garbage_is_ignored_safely() -> None:
    junk = b"-----BEGIN PRIVATE KEY-----\n" + b"QUJD" * 20 + b"\n-----END PRIVATE KEY-----\n"
    scan = scan_key_file("x.pem", junk, ext=".pem", context=Context.PROD, target="t")
    [km] = scan.materials  # unparseable but key-sized: still reported, without metadata
    assert km.algorithm is None and km.kind == "private_key"
    assert (
        scan_key_file(
            "y.der",
            b"\x30\x82\x00\x10" + b"\x00" * 16,
            ext=".der",
            context=Context.PROD,
            target="t",
        ).materials
        == []
    )
    assert (
        scan_text_for_keys(
            "z.txt", "ssh-rsa AAAAnotreal", context=Context.PROD, target="t"
        ).materials
        == []
    )


@pytest.mark.parametrize(
    "text",
    [
        '_START = b"-----BEGIN OPENSSH PRIVATE KEY-----"\n'
        '_END = b"-----END OPENSSH PRIVATE KEY-----"\n',
        'pem = "-----BEGIN PRIVATE KEY-----\\n" + body + "\\n-----END PRIVATE KEY-----"\n',
        'if line.startswith("-----BEGIN RSA PRIVATE KEY-----"):\n    pass\n',
    ],
)
def test_marker_constants_are_not_keys(text: str) -> None:
    scan = scan_text_for_keys("parser.py", text, context=Context.PROD, target="t")
    assert scan.materials == [] and scan.findings == []
