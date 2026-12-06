"""Resource-exhaustion regressions from the security review (findings, keys, quadratic paths, zips).

Every input is generated at test time in ``tmp_path``. Timing bounds are generous (3 s for a
2 MiB file) so they hold on slow CI machines; the fixed code takes well under a second.
"""

from __future__ import annotations

import io
import struct
import time
import tracemalloc
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from pqcheckup.code import keys, sources, strip
from pqcheckup.code.engine import scan_code
from pqcheckup.code.limits import (
    MAX_FINDINGS_PER_RULE_PER_FILE,
    MAX_FINDINGS_PER_SCAN,
    DeadlineReached,
)
from pqcheckup.code.sources import open_directory, open_zip
from pqcheckup.errors import ArchiveRejected
from pqcheckup.models import CodeScanResult, Context, ScanOptions
from tests.helpers.pki import generate_key

MiB = 2**20
SECONDS = 3.0


def _fill(unit: str, head: str = "", size: int = 2 * MiB) -> str:
    return (head + unit * (size // len(unit) + 1))[:size]


def _scan_dir(root: Path, **kw: object) -> tuple[CodeScanResult, float]:
    t = time.perf_counter()
    with open_directory(root) as source:
        result = scan_code(source, ScanOptions(**kw))  # type: ignore[arg-type]
    return result, time.perf_counter() - t


def _scan_files(
    root: Path, files: dict[str, str | bytes], **kw: object
) -> tuple[CodeScanResult, float]:
    for rel, data in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
    return _scan_dir(root, **kw)


# ----------------------------------------------------------------------------- findings caps
def test_findings_are_capped_per_rule_per_file(tmp_path: Path) -> None:
    # PoC: 1 MiB of hashlib.md5 lines gave ~70,000 findings per file.
    body = _fill("hashlib.md5(x)\n", "import hashlib\n", MiB)
    result, elapsed = _scan_files(tmp_path, {f"src/app{i}.py": body for i in range(3)})
    per_file = [f for f in result.findings if f.location.path == "src/app0.py"]
    assert len(per_file) == MAX_FINDINGS_PER_RULE_PER_FILE
    assert len(result.findings) == 3 * MAX_FINDINGS_PER_RULE_PER_FILE
    assert result.stats.truncated is True
    assert any("PY-HASHLIB-WEAK" in e and "src/app0.py" in e for e in result.errors)
    assert elapsed < SECONDS


def test_findings_are_capped_per_scan(tmp_path: Path) -> None:
    body = "import hashlib\n" + "hashlib.md5(x)\n" * MAX_FINDINGS_PER_RULE_PER_FILE
    files = {f"m{i:03}.py": body for i in range(MAX_FINDINGS_PER_SCAN // 50 + 20)}
    result, _ = _scan_files(tmp_path, files)
    assert len(result.findings) == MAX_FINDINGS_PER_SCAN
    assert result.stats.truncated is True
    assert any(f"more than {MAX_FINDINGS_PER_SCAN} findings" in e for e in result.errors)


def test_capped_config_and_manifest_findings(tmp_path: Path) -> None:
    files = {
        "nginx.conf": "ssl_protocols TLSv1;\n" * 400,
        "requirements.txt": "cryptography==1.0\n" * 400,
        "main.tf": 'resource "aws_lb_listener" "x" {\n  protocol = "HTTPS"\n}\n' * 400,
    }
    result, _ = _scan_files(tmp_path, files)
    by_rule: dict[tuple[str, str], int] = {}
    for f in result.findings:
        key = (f.location.path, f.rule_id)
        by_rule[key] = by_rule.get(key, 0) + 1
    assert max(by_rule.values()) == MAX_FINDINGS_PER_RULE_PER_FILE
    assert result.stats.truncated is True


# ----------------------------------------------------------------------------- keys
def _counting_loader(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, object]]:
    calls: list[dict[str, object]] = []
    real = keys.serialization.load_der_private_key

    def spy(data: bytes, password: bytes | None = None, **kw: object) -> object:
        calls.append({"size": len(data), **kw})
        return real(data, password, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(keys.serialization, "load_der_private_key", spy)
    return calls


def test_rsa_keys_are_never_validated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # PoC: six RSA-8192 PEM keys took ~5 s each in full key validation.
    calls = _counting_loader(monkeypatch)
    key = rsa.generate_private_key(65537, 4096)
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    p12 = pkcs12.serialize_key_and_certificates(b"x", key, None, None, ser.NoEncryption())
    result, elapsed = _scan_files(
        tmp_path, {"deploy/server.pem": pem * 80, "deploy/bundle.p12": p12}
    )
    assert elapsed < SECONDS
    assert calls and all(c.get("unsafe_skip_rsa_key_validation") is True for c in calls)
    pem_keys = [k for k in result.key_material if k.path == "deploy/server.pem"]
    assert len(pem_keys) == keys.MAX_MATERIALS_PER_FILE  # the cap is checked before parsing
    assert len(calls) == keys.MAX_MATERIALS_PER_FILE + 1  # + the PKCS#12 key
    [p12_key] = [k for k in result.key_material if k.path == "deploy/bundle.p12"]
    assert (p12_key.algorithm, p12_key.key_size) == ("RSA", 4096)


def test_oversized_and_encrypted_der_keys_are_not_loaded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _counting_loader(monkeypatch)
    ec = generate_key("ec-p256")
    encrypted = ec.private_bytes(
        ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(b"pw")
    )
    plain = ec.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    # A PKCS#8 header claiming RSA, padded past MAX_KEY_DER_BYTES.
    alg = bytes.fromhex("300d06092a864886f70d0101010500")
    inner = b"\x02\x01\x00" + alg + b"\x04\x83" + (40_000).to_bytes(3, "big") + b"\x00" * 40_000
    huge = b"\x30\x83" + len(inner).to_bytes(3, "big") + inner
    result, _ = _scan_files(
        tmp_path, {"k/enc.der": encrypted, "k/plain.der": plain, "k/huge.der": huge}
    )
    sizes = sorted(c["size"] for c in calls)
    assert sizes == [len(plain)]
    meta = {k.path: k for k in result.key_material}
    assert meta["k/enc.der"].encrypted is True
    assert meta["k/huge.der"].algorithm == "RSA" and meta["k/huge.der"].key_size is None


def test_garbage_p12_is_a_keystore(tmp_path: Path) -> None:
    result, _ = _scan_files(tmp_path, {"a.p12": b"\x30\x82\x01\x00" + b"\x01" * 256})
    assert {f.rule_id for f in result.findings} == {"KEYSTORE-PRESENT"}


def test_key_scan_honours_the_deadline() -> None:
    text = _fill("-----BEGIN AB-----\n", size=64 * 1024)
    with pytest.raises(DeadlineReached):
        keys.scan_text_for_keys(
            "x.pem", text, context=Context.PROD, target="t", deadline=time.monotonic() - 1
        )


# ----------------------------------------------------------------------------- quadratic paths
KINDS: dict[str, Callable[[], str]] = {
    "py_quotes.py": lambda: _fill('"', "import hashlib\nhashlib.md5(x)\n"),
    "py_quote_lines.py": lambda: _fill('"\n', "import hashlib\nhashlib.md5(x)\n"),
    "py_indented_quotes.py": lambda: _fill('  "\n', "import hashlib\nhashlib.md5(x)\n"),
    "md5_lines.py": lambda: _fill("hashlib.md5(x)\n", "import hashlib\n"),
    "markers.pem": lambda: _fill("-----BEGIN AB-----\n"),
    "markers.py": lambda: _fill("-----BEGIN AB-----\n", "import ssl\n"),
    "js_quotes.js": lambda: _fill("''", "const c = require('crypto'); c.createHash('md5');\n"),
    "nested.conf": lambda: _fill("http {\n", size=MiB) + _fill("ssl_protocols TLSv1;\n", size=MiB),
    "main.tf": lambda: _fill('resource "aws_lb_listener" "x" {\n  protocol = "HTTPS"\n}\n'),
    "package.json": lambda: (
        '{"dependencies": {'
        + ",".join(f'"jsonwebtoken{i}": "1"' for i in range(80_000))
        + ', "jsonwebtoken": "1"}}'
    ),
    "requirements.txt": lambda: _fill("cryptography==1.0\n"),
}


@pytest.mark.parametrize("name", sorted(KINDS))
def test_adversarial_2mib_file_scans_quickly(tmp_path: Path, name: str) -> None:
    result, elapsed = _scan_files(tmp_path, {name: KINDS[name]()})
    assert elapsed < SECONDS, f"{name}: {elapsed:.2f}s"
    assert len(result.findings) <= 3 * MAX_FINDINGS_PER_RULE_PER_FILE


@pytest.mark.parametrize("size_kib", [256, 512])
def test_python_string_stripping_is_linear(size_kib: int) -> None:
    # PoC: 256 KiB of '"' took 5.4 s and 512 KiB took 21 s (quadratic).
    text = '"' * (size_kib * 1024)
    t = time.perf_counter()
    out = strip.strip_comments(text, "python")
    assert time.perf_counter() - t < 1.0
    assert out.strip() == ""  # one over-long line: blanked


def test_stripping_stops_after_max_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(strip, "MAX_TOKENS", 3)
    text = "a # one\nb # two\nc # three\nd # four\n"
    out = strip.strip_comments(text, "python")
    assert "one" not in out and "three" not in out
    assert "four" in out  # left as-is after the cap


def test_deadline_interrupts_a_single_file(tmp_path: Path) -> None:
    files = {"big.py": _fill('"\n', "import hashlib\nhashlib.md5(x)\n")}
    result, elapsed = _scan_files(tmp_path, files, code_deadline_s=0.01)
    assert result.stats.truncated is True
    assert result.findings == []
    assert any("time budget" in e and "big.py" in e for e in result.errors)
    assert elapsed < 1.5


# ------------------------------------------------------------------------ zip central directory
def _cd_bomb(path: Path, entries: int, *, declared: int | None = None) -> None:
    """One local header and ``entries`` central-directory records pointing at it (PoC layout)."""
    name = b"a"
    local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, 0, 0, 1, 0) + name
    cd = io.BytesIO()
    for i in range(entries):
        nm = b"%x" % i
        cd.write(
            struct.pack(
                "<4sHHHHHHIIIHHHHHII",
                b"PK\x01\x02",
                *(20, 20, 0, 0, 0, 0, 0, 0, 0, len(nm), 0, 0, 0, 0, 0, 0),
            )
            + nm
        )
    cd_bytes = cd.getvalue()
    count = entries if declared is None else declared
    if count < 0xFFFF:
        eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, count, count, len(cd_bytes), 41, 0)
        path.write_bytes(local + cd_bytes + eocd)
        return
    z64 = struct.pack(
        "<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0, count, count, len(cd_bytes), 41
    )
    loc = struct.pack("<4sIQI", b"PK\x06\x07", 0, len(local) + len(cd_bytes), 1)
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    path.write_bytes(local + cd_bytes + z64 + loc + eocd)


def _no_zipfile(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("zipfile.ZipFile must not be built for this archive")

    monkeypatch.setattr(sources.zipfile, "ZipFile", boom)


@pytest.mark.parametrize(
    ("entries", "declared", "match"),
    [
        (25_000, None, "too many entries"),  # plain EOCD
        (70_000, None, "too many entries"),  # Zip64 EOCD (count > 0xFFFF)
        (25_000, 1, "too many entries"),  # EOCD count lies: the walk counts records
        (100_000, 1, "central directory too large"),  # 4.8 MB directory
    ],
)
def test_central_directory_is_checked_before_zipfile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    entries: int,
    declared: int | None,
    match: str,
) -> None:
    path = tmp_path / "cd.zip"
    _cd_bomb(path, entries, declared=declared)
    _no_zipfile(monkeypatch)
    tracemalloc.start()
    try:
        with pytest.raises(ArchiveRejected, match=match):
            open_zip(path)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 * MiB


def test_zip_comments(tmp_path: Path) -> None:
    path = tmp_path / "c.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("a.py", b"x = 1\n")
        zf.comment = b"built by CI " * 10
    with open_zip(path) as source:
        assert [f.rel_path for f in source.iter_files()] == ["a.py"]
    # A fake end record inside the comment: zipfile reads that one (and fails); so do we.
    with zipfile.ZipFile(path, "a") as zf:
        zf.comment = b"PK\x05\x06 not a real record " * 10
    with pytest.raises(ArchiveRejected):
        open_zip(path)
