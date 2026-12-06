"""Code sources: local directories and uploaded zips (IMPLEMENTATION_PLAN.md §4, §6.1, §6.6).

Owner: workstream B. ``SourceFile``, ``ZipLimits`` and the ``CodeSource`` protocol are frozen
contracts (the web app and ``pqcheckup.ports`` depend on them).

* ``open_directory`` walks a tree without following symlinks, pruning dependency/build folders
  (``.git``, ``node_modules``, ``.venv`` …) and ``exclude`` globs.
* ``open_zip`` reads an archive **in place**: nothing is ever extracted to disk. The end of
  central directory record is read first, so an archive with too many entries or an oversized
  central directory is rejected before ``zipfile`` builds an object per entry. Every entry is
  checked against ``ZipLimits`` before anything is read (§6.6); entries are read by streaming
  through ``ZipFile.open`` with the size enforced as bytes arrive.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import stat
import struct
import zipfile
import zlib
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from os import PathLike
from pathlib import Path
from typing import Protocol, Self, runtime_checkable

from pqcheckup.errors import ArchiveRejected

__all__ = ["SKIP_DIRS", "CodeSource", "SourceFile", "ZipLimits", "open_directory", "open_zip"]


@dataclass(frozen=True)
class SourceFile:
    rel_path: str  # POSIX, relative to the source root
    size: int
    read: Callable[[], bytes]


@dataclass(frozen=True)
class ZipLimits:
    max_entries: int = 20_000
    max_total_bytes: int = 200 * 2**20
    max_file_bytes: int = 5 * 2**20
    max_ratio: int = 100


@runtime_checkable
class CodeSource(Protocol):
    """A context manager yielding files. ``skipped`` collects ``"path: reason"`` strings."""

    label: str
    skipped: list[str]

    def iter_files(self) -> Iterator[SourceFile]: ...

    def __enter__(self) -> Self: ...

    def __exit__(self, *exc_info: object) -> None: ...


#: Directory names that are never descended into (§6.1 step 1).
SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "site-packages",
        "__pycache__",
        ".tox",
        "Pods",
        "Carthage",
        ".gradle",
        "target",
        "build",
        "dist",
        ".next",
    }
)
#: Hard cap on bytes read for any single file from a directory (keys/keystores included).
MAX_READ_BYTES = 5 * 2**20
_RATIO_MIN_SIZE = 64 * 1024  # the ratio check applies to entries larger than 64 KiB
#: Central directories larger than this are rejected before zipfile parses them.
MAX_CENTRAL_DIRECTORY_BYTES = 4 * 2**20
_EOCD_SIG = b"PK\x05\x06"
_EOCD_SIZE = 22
_Z64_LOCATOR_SIG = b"PK\x06\x07"
_Z64_LOCATOR_SIZE = 20
_Z64_EOCD_SIG = b"PK\x06\x06"
_Z64_EOCD_SIZE = 56
_CDH_SIG = b"PK\x01\x02"
_CDH_SIZE = 46
_CHUNK = 64 * 1024
_MAX_SKIPPED = 2000  # memory bound on recorded skip reasons


def _excluded(rel_path: str, patterns: Sequence[str]) -> bool:
    """``fnmatch`` against the path, any parent directory, or the basename."""
    if not patterns:
        return False
    base = posixpath.basename(rel_path)
    for pat in patterns:
        p = pat.strip().rstrip("/")
        if not p:
            continue
        if fnmatch.fnmatchcase(rel_path, p) or fnmatch.fnmatchcase(base, p):
            return True
        if fnmatch.fnmatchcase(rel_path, p + "/*"):
            return True
    return False


class _Base:
    label: str
    skipped: list[str]

    def _skip(self, path: str, reason: str) -> None:
        if len(self.skipped) < _MAX_SKIPPED:
            self.skipped.append(f"{path}: {reason}")


# ----------------------------------------------------------------------------------- directories
class DirectorySource(_Base):
    def __init__(self, root: Path, exclude: Sequence[str]) -> None:
        self.root = root
        self.exclude = tuple(exclude)
        self.label = root.name or str(root)
        self.skipped = []

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None

    def _reader(self, path: Path) -> Callable[[], bytes]:
        def read() -> bytes:
            with path.open("rb") as fh:
                return fh.read(MAX_READ_BYTES)

        return read

    def iter_files(self) -> Iterator[SourceFile]:
        root = self.root
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            base = Path(dirpath)
            rel_dir = base.relative_to(root).as_posix()
            rel_dir = "" if rel_dir == "." else rel_dir
            keep: list[str] = []
            for d in sorted(dirnames):
                rel = f"{rel_dir}/{d}" if rel_dir else d
                if d in SKIP_DIRS:
                    self._skip(rel + "/", "skipped directory")
                elif (base / d).is_symlink():
                    self._skip(rel + "/", "symlink")
                elif _excluded(rel, self.exclude):
                    self._skip(rel + "/", "excluded")
                else:
                    keep.append(d)
            dirnames[:] = keep
            for name in sorted(filenames):
                rel = f"{rel_dir}/{name}" if rel_dir else name
                full = base / name
                try:
                    st = full.lstat()
                except OSError:
                    self._skip(rel, "unreadable")
                    continue
                if stat.S_ISLNK(st.st_mode):
                    self._skip(rel, "symlink")
                    continue
                if not stat.S_ISREG(st.st_mode):
                    self._skip(rel, "not a regular file")
                    continue
                if _excluded(rel, self.exclude):
                    self._skip(rel, "excluded")
                    continue
                yield SourceFile(rel_path=rel, size=st.st_size, read=self._reader(full))


def open_directory(path: str | PathLike[str], *, exclude: Sequence[str] = ()) -> CodeSource:
    """Walk a local directory (skip rules in §6.1 step 1)."""
    root = Path(path)
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    return DirectorySource(root.resolve(), exclude)


# ----------------------------------------------------------------------------------- zips
def _normalize(name: str) -> tuple[str | None, str]:
    """(normalized POSIX path, "") or (None, reason) for unsafe names."""
    p = name.replace("\\", "/")
    if "\x00" in p:
        return None, "NUL in name"
    if p.startswith("/"):
        return None, "absolute path"
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        return None, "drive letter"
    parts = [s for s in p.split("/") if s not in ("", ".")]
    if any(s == ".." for s in parts):
        return None, "path traversal"
    if not parts:
        return None, "empty name"
    return "/".join(parts), ""


class ZipSource(_Base):
    def __init__(
        self, zf: zipfile.ZipFile, entries: list[tuple[str, zipfile.ZipInfo]], limits: ZipLimits
    ) -> None:
        self._zf = zf
        self._entries = entries
        self._limits = limits
        self.label = "upload.zip"
        self.skipped = []

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        self._zf.close()

    def _reader(self, info: zipfile.ZipInfo) -> Callable[[], bytes]:
        limit = min(info.file_size, self._limits.max_file_bytes)
        zf = self._zf

        def read() -> bytes:
            chunks: list[bytes] = []
            total = 0
            try:
                with zf.open(info, "r") as fh:
                    while True:
                        chunk = fh.read(_CHUNK)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > limit:
                            raise ArchiveRejected(
                                f"entry {info.filename!r} is larger than its declared size"
                            )
                        chunks.append(chunk)
            except ArchiveRejected:
                raise
            except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError) as exc:
                raise ArchiveRejected(f"corrupt entry {info.filename!r}: {exc}") from exc
            if total != info.file_size:
                raise ArchiveRejected(f"entry {info.filename!r} does not match its declared size")
            return b"".join(chunks)

        return read

    def iter_files(self) -> Iterator[SourceFile]:
        for rel, info in self._entries:
            yield SourceFile(rel_path=rel, size=info.file_size, read=self._reader(info))


def open_zip(
    path: str | PathLike[str],
    *,
    limits: ZipLimits = ZipLimits(),
    exclude: Sequence[str] = (),
    label: str = "upload.zip",
) -> CodeSource:
    """Read a zip in place, never extracting to disk.

    Raises ``pqcheckup.errors.ArchiveRejected``.
    """
    _precheck_central_directory(path, limits)
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, ValueError) as exc:
        raise ArchiveRejected("not a valid zip") from exc
    try:
        source = _plan_zip(zf, limits, exclude)
    except BaseException:
        zf.close()
        raise
    source.label = label
    return source


def _precheck_central_directory(path: str | PathLike[str], limits: ZipLimits) -> None:
    """Find the central directory exactly as ``zipfile`` will, and count its entries cheaply.

    ``zipfile`` reads the whole central directory and builds a ``ZipInfo`` per record before we
    can look at the entry count (hundreds of MB for a crafted 20 MB archive), and it walks the
    directory by its byte size, not the declared count. So this mirrors ``zipfile._EndRecData``
    / ``_EndRecData64`` / ``_handle_prepended_data`` (same record, same directory start), rejects
    oversized directories, then walks the record headers counting entries.
    """
    try:
        with open(path, "rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            if size < _EOCD_SIZE:
                raise ArchiveRejected("not a valid zip")
            fh.seek(size - _EOCD_SIZE)
            rec = fh.read(_EOCD_SIZE)
            if rec[:4] == _EOCD_SIG and rec[-2:] == b"\0\0":
                eocd_pos = size - _EOCD_SIZE  # no archive comment
            else:
                tail_start = max(size - 0xFFFF - _EOCD_SIZE, 0)
                fh.seek(tail_start)
                tail = fh.read()
                idx = tail.rfind(_EOCD_SIG)  # zipfile takes the last signature, too
                if idx < 0 or idx + _EOCD_SIZE > len(tail):
                    raise ArchiveRejected("not a valid zip")
                eocd_pos = tail_start + idx
                rec = tail[idx : idx + _EOCD_SIZE]
            count, cd_size = struct.unpack_from("<HI", rec, 10)
            location = eocd_pos
            locator_pos = eocd_pos - _Z64_LOCATOR_SIZE
            if locator_pos >= 0:
                fh.seek(locator_pos)
                sig, _, reloff, _ = struct.unpack("<4sIQI", fh.read(_Z64_LOCATOR_SIZE))
                if sig == _Z64_LOCATOR_SIG:
                    z64_pos = locator_pos - _Z64_EOCD_SIZE
                    if reloff > z64_pos:
                        raise ArchiveRejected("not a valid zip")
                    fh.seek(reloff)
                    z64 = fh.read(_Z64_EOCD_SIZE)
                    extra = z64_pos - reloff
                    if not z64.startswith(_Z64_EOCD_SIG) and reloff != z64_pos:
                        fh.seek(z64_pos)
                        z64 = fh.read(_Z64_EOCD_SIZE)
                        extra = 0
                    if len(z64) != _Z64_EOCD_SIZE or not z64.startswith(_Z64_EOCD_SIG):
                        raise ArchiveRejected("not a valid zip")
                    count, cd_size = struct.unpack_from("<QQ", z64, 32)
                    location = z64_pos - extra
            if count > limits.max_entries:
                raise ArchiveRejected(f"too many entries ({count} > {limits.max_entries})")
            if cd_size > MAX_CENTRAL_DIRECTORY_BYTES:
                raise ArchiveRejected(
                    f"central directory too large ({cd_size} > {MAX_CENTRAL_DIRECTORY_BYTES} bytes)"
                )
            cd_start = location - cd_size
            if cd_start < 0:
                raise ArchiveRejected("not a valid zip")
            fh.seek(cd_start)
            cd = fh.read(cd_size)
    except (OSError, struct.error) as exc:
        raise ArchiveRejected("not a valid zip") from exc
    entries = 0
    pos = 0
    while pos + _CDH_SIZE <= len(cd) and cd[pos : pos + 4] == _CDH_SIG:
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", cd, pos + 28)
        pos += _CDH_SIZE + name_len + extra_len + comment_len
        entries += 1
        if entries > limits.max_entries:
            raise ArchiveRejected(f"too many entries (more than {limits.max_entries})")


def _plan_zip(zf: zipfile.ZipFile, limits: ZipLimits, exclude: Sequence[str]) -> ZipSource:
    infos = zf.infolist()
    if len(infos) > limits.max_entries:
        raise ArchiveRejected(f"too many entries ({len(infos)} > {limits.max_entries})")
    skipped: list[str] = []
    entries: list[tuple[str, zipfile.ZipInfo]] = []
    pruned: set[str] = set()
    total = 0

    def skip(name: str, reason: str) -> None:
        if len(skipped) < _MAX_SKIPPED:
            skipped.append(f"{name}: {reason}")

    for info in infos:
        if info.is_dir():
            continue
        # Bomb checks run on every file entry, whether or not we would read it.
        if info.file_size > _RATIO_MIN_SIZE and (
            info.compress_size <= 0 or info.file_size / info.compress_size > limits.max_ratio
        ):
            raise ArchiveRejected(
                f"compression ratio of {info.filename!r} exceeds {limits.max_ratio}:1"
            )
        total += info.file_size
        if total > limits.max_total_bytes:
            raise ArchiveRejected(
                f"declared uncompressed size exceeds {limits.max_total_bytes} bytes"
            )
        rel, reason = _normalize(info.filename)
        shown = info.filename[:200]
        if rel is None:
            skip(shown, reason)
            continue
        mode = (info.external_attr >> 16) & 0o170000
        if mode == stat.S_IFLNK:
            skip(rel, "symlink")
            continue
        if info.flag_bits & 0x1:
            skip(rel, "encrypted entry")
            continue
        segs = rel.split("/")
        hit = next((i for i, s in enumerate(segs[:-1]) if s in SKIP_DIRS), None)
        if hit is not None:
            prefix = "/".join(segs[: hit + 1]) + "/"
            if prefix not in pruned:  # one line per pruned folder, not per file
                pruned.add(prefix)
                skip(prefix, "skipped directory")
            continue
        if _excluded(rel, exclude):
            skip(rel, "excluded")
            continue
        if info.file_size > limits.max_file_bytes:
            skip(rel, "too large")
            continue
        entries.append((rel, info))
    source = ZipSource(zf, entries, limits)
    source.skipped = skipped
    return source
