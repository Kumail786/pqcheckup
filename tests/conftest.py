"""Shared pytest fixtures (IMPLEMENTATION_PLAN.md §2 step 6). Coordinator-owned.

Fixtures
--------
openssl_bin    (session) path to an OpenSSL >= 3.5 binary for ``s_server`` tests. Search order:
               $PQCHECKUP_OPENSSL, /opt/homebrew/bin/openssl, /usr/local/opt/openssl@3/bin/openssl,
               ``which openssl``. LibreSSL and OpenSSL < 3.5 are rejected. Skips the test when none
               is found, or FAILS it when PQCHECKUP_REQUIRE_OPENSSL=1.
free_port      an unused localhost TCP port.
now            fixed clock: 2026-12-06 12:00 UTC (the date the plan's facts were observed).
golden         loader: ``golden("endpoint_pq_default_legacy")`` -> EndpointResult,
               ``golden("code_result_mixed")`` -> CodeScanResult.
golden_expected  dict parsed from tests/data/golden/EXPECTED.toml.
golden_names   every golden file stem.
fast_options   ScanOptions(timeout_s=2, endpoint_budget_s=20).
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import pytest

from pqcheckup.models import CodeScanResult, EndpointResult, ScanOptions
from pqcheckup.serialization import load_code_result, load_endpoint

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
GOLDEN_DIR = TESTS_DIR / "data" / "golden"
FIXED_NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
MIN_OPENSSL = (3, 5, 0)

_OPENSSL_VERSION_RE = re.compile(r"^OpenSSL (\d+)\.(\d+)\.(\d+)")


def _openssl_candidates() -> list[str]:
    candidates = [
        os.environ.get("PQCHECKUP_OPENSSL", ""),
        "/opt/homebrew/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        shutil.which("openssl") or "",
    ]
    seen: list[str] = []
    for c in candidates:
        if c and c not in seen:
            seen.append(c)
    return seen


@cache
def _openssl_version(path: str) -> tuple[int, int, int] | None:
    """Parsed ``openssl version``; None for LibreSSL, missing or broken binaries."""
    if not Path(path).is_file():
        return None
    try:
        out = subprocess.run(
            [path, "version"], capture_output=True, text=True, timeout=10, check=False
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    match = _OPENSSL_VERSION_RE.match(out)  # "LibreSSL 3.3.6" never matches
    if not match:
        return None
    return int(match[1]), int(match[2]), int(match[3])


def find_openssl() -> str | None:
    for path in _openssl_candidates():
        version = _openssl_version(path)
        if version is not None and version >= MIN_OPENSSL:
            return path
    return None


@pytest.fixture(scope="session")
def openssl_bin() -> str:
    path = find_openssl()
    if path is None:
        tried = ", ".join(_openssl_candidates()) or "(none)"
        msg = f"no OpenSSL >= 3.5 found (tried: {tried}); set PQCHECKUP_OPENSSL"
        if os.environ.get("PQCHECKUP_REQUIRE_OPENSSL") == "1":
            pytest.fail(msg)
        pytest.skip(msg)
    return path


@pytest.fixture
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def now() -> datetime:
    return FIXED_NOW


def golden_path(name: str) -> Path:
    stem = name.removesuffix(".json")
    path = GOLDEN_DIR / f"{stem}.json"
    if not path.is_file():
        raise FileNotFoundError(f"no golden file {path.name}; run `python tools/make_golden.py`")
    return path


def load_golden(name: str) -> EndpointResult | CodeScanResult:
    path = golden_path(name)
    if path.stem.startswith("code_"):
        return load_code_result(path, strict=True)
    if path.stem.startswith("endpoint_"):
        return load_endpoint(path, strict=True)
    raise ValueError(f"golden file {path.name} must start with endpoint_ or code_")


def golden_stems() -> list[str]:
    return sorted(p.stem for p in GOLDEN_DIR.glob("*.json"))


@pytest.fixture
def golden() -> Callable[[str], EndpointResult | CodeScanResult]:
    return load_golden


@pytest.fixture(scope="session")
def golden_expected() -> dict[str, dict[str, object]]:
    with (GOLDEN_DIR / "EXPECTED.toml").open("rb") as fh:
        return tomllib.load(fh)


@pytest.fixture(scope="session")
def golden_names() -> list[str]:
    return golden_stems()


@pytest.fixture
def fast_options() -> ScanOptions:
    return ScanOptions(timeout_s=2, endpoint_budget_s=20)
