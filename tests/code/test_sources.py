"""Directory walking and zip safety (IMPLEMENTATION_PLAN.md §6.1 step 1, §6.6)."""

from __future__ import annotations

import io
import os
import struct
import uuid
import zipfile
from pathlib import Path

import pytest

from pqcheckup.code.engine import scan_code
from pqcheckup.code.sources import (
    MAX_READ_BYTES,
    SKIP_DIRS,
    CodeSource,
    ZipLimits,
    open_directory,
    open_zip,
)
from pqcheckup.errors import ArchiveRejected
from pqcheckup.models import ScanOptions

RSA_LINE = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "rsa.generate_private_key(65537, 2048)\n"
)


def _zip(path: Path, entries: list[tuple[str | zipfile.ZipInfo, bytes]], **kw: int) -> Path:
    with zipfile.ZipFile(path, "w", compression=kw.get("compression", zipfile.ZIP_STORED)) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return path


def _read_all(source: CodeSource) -> dict[str, bytes]:
    with source:
        return {f.rel_path: f.read() for f in source.iter_files()}


def _tree(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*")}


def _patch_sizes(data: bytes, new_size: int) -> bytes:
    """Rewrite the uncompressed size in every local and central header of a one-entry zip."""
    buf = bytearray(data)
    local = buf.find(b"PK\x03\x04")
    central = buf.find(b"PK\x01\x02")
    struct.pack_into("<I", buf, local + 22, new_size)
    struct.pack_into("<I", buf, central + 24, new_size)
    return bytes(buf)


# ----------------------------------------------------------------------------------- zips
def test_zip_bomb_is_rejected(tmp_path: Path) -> None:
    bomb = _zip(
        tmp_path / "bomb.zip",
        [("ok.py", b"x = 1\n"), ("zeros.bin", b"\0" * (2 * 2**20))],
        compression=zipfile.ZIP_DEFLATED,
    )
    with pytest.raises(ArchiveRejected, match="compression ratio"):
        open_zip(bomb)


def test_small_highly_compressible_entry_is_allowed(tmp_path: Path) -> None:
    path = _zip(
        tmp_path / "small.zip", [("a.py", b"\n" * 60_000)], compression=zipfile.ZIP_DEFLATED
    )
    assert _read_all(open_zip(path)) == {"a.py": b"\n" * 60_000}


def test_ratio_is_checked_for_every_entry_over_64k(tmp_path: Path) -> None:
    # The reviewer's PoC: three 1 MiB .py files (not over 1 MiB each) at ~500:1.
    body = (b"import hashlib\n" + b"hashlib.md5(x)\n" * 70_000)[: 2**20]
    path = _zip(
        tmp_path / "bomb.zip",
        [(f"src/app{i}.py", body) for i in range(3)],
        compression=zipfile.ZIP_DEFLATED,
    )
    with pytest.raises(ArchiveRejected, match="compression ratio"):
        open_zip(path)
    edge = _zip(tmp_path / "e.zip", [("b.py", b"\0" * 70_000)], compression=zipfile.ZIP_DEFLATED)
    with pytest.raises(ArchiveRejected, match="compression ratio"):
        open_zip(edge)


def test_unsafe_names_and_symlinks_are_skipped(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    abs_name = f"/tmp/pqcheckup-abs-{uuid.uuid4().hex}.py"
    link = zipfile.ZipInfo("link.py")
    link.external_attr = 0o120777 << 16
    path = _zip(
        work / "up.zip",
        [
            ("../evil.py", b"EVIL"),
            ("a/../../evil2.py", b"EVIL"),
            (abs_name, b"ABS"),
            ("C:/win.py", b"WIN"),
            (link, b"../../../etc/passwd"),
            ("src\\app.py", b"ok"),
            ("./src/b.py", b"ok"),
            ("node_modules/x/index.js", b"skip"),
            ("src/dir/", b""),
        ],
    )
    before = _tree(tmp_path)
    source = open_zip(path)
    files = _read_all(source)
    assert files == {"src/app.py": b"ok", "src/b.py": b"ok"}
    reasons = dict(s.rsplit(": ", 1) for s in source.skipped)
    assert reasons["../evil.py"] == "path traversal"
    assert reasons["a/../../evil2.py"] == "path traversal"
    assert reasons[abs_name] == "absolute path"
    assert reasons["C:/win.py"] == "drive letter"
    assert reasons["link.py"] == "symlink"
    assert reasons["node_modules/"] == "skipped directory"
    # Nothing is extracted: the tree is unchanged and no file appears outside it.
    assert _tree(tmp_path) == before
    assert not (tmp_path / "evil.py").exists()
    assert not Path(abs_name).exists()


def test_encrypted_entries_are_skipped(tmp_path: Path) -> None:
    raw = (_zip(tmp_path / "e.zip", [("secret.py", b"x")])).read_bytes()
    buf = bytearray(raw)
    central = buf.find(b"PK\x01\x02")
    struct.pack_into("<H", buf, central + 8, 0x1)
    (tmp_path / "e.zip").write_bytes(bytes(buf))
    source = open_zip(tmp_path / "e.zip")
    assert _read_all(source) == {}
    assert source.skipped == ["secret.py: encrypted entry"]


def test_too_many_entries_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "many.zip"
    with zipfile.ZipFile(path, "w") as zf:
        for i in range(20_001):
            zf.writestr(f"f{i}.txt", b"")
    with pytest.raises(ArchiveRejected, match="too many entries"):
        open_zip(path)


def test_exactly_the_entry_limit_is_allowed(tmp_path: Path) -> None:
    path = _zip(tmp_path / "few.zip", [(f"f{i}.py", b"") for i in range(5)])
    assert len(_read_all(open_zip(path, limits=ZipLimits(max_entries=5)))) == 5


@pytest.mark.parametrize("declared", [10, 50_000])
def test_lying_header_size_is_rejected(tmp_path: Path, declared: int) -> None:
    raw = _zip(tmp_path / "ok.zip", [("big.py", b"a" * 5000)]).read_bytes()
    (tmp_path / "lie.zip").write_bytes(_patch_sizes(raw, declared))
    source = open_zip(tmp_path / "lie.zip")
    with source, pytest.raises(ArchiveRejected):
        for f in source.iter_files():
            f.read()


def test_declared_total_size_limit(tmp_path: Path) -> None:
    path = _zip(tmp_path / "t.zip", [("a.py", b"a" * 600), ("b.py", b"b" * 600)])
    with pytest.raises(ArchiveRejected, match="declared uncompressed size"):
        open_zip(path, limits=ZipLimits(max_total_bytes=1000))


def test_large_entries_are_skipped_not_read(tmp_path: Path) -> None:
    path = _zip(tmp_path / "l.zip", [("big.py", b"a" * 2000), ("small.py", b"b")])
    source = open_zip(path, limits=ZipLimits(max_file_bytes=1000))
    assert _read_all(source) == {"small.py": b"b"}
    assert source.skipped == ["big.py: too large"]


@pytest.mark.parametrize("payload", [b"", b"not a zip at all", b"PK\x03\x04" + b"\0" * 40])
def test_non_zip_is_rejected(tmp_path: Path, payload: bytes) -> None:
    path = tmp_path / "x.zip"
    path.write_bytes(payload)
    with pytest.raises(ArchiveRejected, match="not a valid zip"):
        open_zip(path)


def test_nested_archives_are_not_opened(tmp_path: Path) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("inner.py", RSA_LINE)
    path = _zip(tmp_path / "outer.zip", [("lib/inner.zip", inner.getvalue())])
    with open_zip(path) as source:
        result = scan_code(source, ScanOptions())
    assert result.findings == []


def test_zip_scan_end_to_end(tmp_path: Path) -> None:
    path = _zip(
        tmp_path / "up.zip",
        [("app/main.py", RSA_LINE.encode()), ("../evil.py", RSA_LINE.encode())],
    )
    with open_zip(path, exclude=["docs"], label="project.zip") as source:
        assert source.label == "project.zip"
        result = scan_code(source, ScanOptions())
    assert [(f.location.path, f.rule_id) for f in result.findings] == [
        ("app/main.py", "PY-RSA-KEYGEN")
    ]
    assert result.stats.files_skipped.get("path_traversal") == 1
    assert result.skipped_entries == ["../evil.py: path traversal"]


# ----------------------------------------------------------------------------------- directories
def test_directory_walk_skips(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(RSA_LINE)
    (root / "docs").mkdir()
    (root / "docs" / "notes.py").write_text(RSA_LINE)
    for d in ("node_modules", ".git", "build"):
        (root / d).mkdir()
        (root / d / "x.py").write_text(RSA_LINE)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(RSA_LINE)
    (root / "linked_dir").symlink_to(outside, target_is_directory=True)
    (root / "src" / "linked.py").symlink_to(outside / "secret.py")
    os.mkfifo(root / "src" / "pipe")
    source = open_directory(root, exclude=["docs/"])
    files = _read_all(source)
    assert set(files) == {"src/app.py"}
    reasons = dict(s.rsplit(": ", 1) for s in source.skipped)
    assert reasons["linked_dir/"] == "symlink"
    assert reasons["src/linked.py"] == "symlink"
    assert reasons["src/pipe"] == "not a regular file"
    assert reasons["docs/"] == "excluded"
    assert {reasons[f"{d}/"] for d in ("node_modules", ".git", "build")} == {"skipped directory"}
    assert {"node_modules", ".git", "build"} <= SKIP_DIRS


@pytest.mark.parametrize(
    ("pattern", "kept"),
    [
        ("*.py", set()),
        ("src", set()),
        ("src/*", set()),
        ("gen_*.py", {"src/app.py"}),
        ("src/gen_main.py", {"src/app.py"}),
        ("other", {"src/app.py", "src/gen_main.py"}),
    ],
)
def test_exclude_globs(tmp_path: Path, pattern: str, kept: set[str]) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n")
    (tmp_path / "src" / "gen_main.py").write_text("x = 1\n")
    assert set(_read_all(open_directory(tmp_path, exclude=[pattern]))) == kept


def test_directory_reads_are_capped(tmp_path: Path) -> None:
    (tmp_path / "huge.py").write_bytes(b"a" * (MAX_READ_BYTES + 10))
    [data] = _read_all(open_directory(tmp_path)).values()
    assert len(data) == MAX_READ_BYTES


def test_open_directory_rejects_files(tmp_path: Path) -> None:
    (tmp_path / "f.py").write_text("x")
    with pytest.raises(NotADirectoryError):
        open_directory(tmp_path / "f.py")


def test_scan_options_exclude_applies_too(tmp_path: Path) -> None:
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "lib.py").write_text(RSA_LINE)
    (tmp_path / "main.py").write_text(RSA_LINE)
    with open_directory(tmp_path) as source:
        result = scan_code(source, ScanOptions(code_exclude=["vendor/*"]))
    assert [f.location.path for f in result.findings] == ["main.py"]
    assert result.stats.files_skipped.get("excluded") == 1
