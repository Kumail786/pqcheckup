"""Shared helpers for the code-scanner tests (workstream B)."""

from __future__ import annotations

import tomllib
from functools import cache
from pathlib import Path
from typing import Any

from pqcheckup.code.engine import scan_code
from pqcheckup.code.sources import open_directory
from pqcheckup.models import CodeScanResult, ScanOptions

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "code"


@cache
def scan_fixture(name: str) -> CodeScanResult:
    """Scan ``tests/fixtures/code/<name>`` as its own root (cached per test session)."""
    with open_directory(FIXTURES / name) as source:
        return scan_code(source, ScanOptions())


def load_expect(name: str) -> dict[str, Any]:
    with (FIXTURES / name / "expect.toml").open("rb") as fh:
        return tomllib.load(fh)
