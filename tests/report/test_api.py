"""pqcheckup.api delegation and write_outputs (scanners monkeypatched; no network)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pqcheckup import api, constants
from pqcheckup.models import IpPolicy, ScanOptions, TargetSpec
from pqcheckup.serialization import load_report
from tests.risk.factories import code_result, combined_report, endpoint


def test_write_outputs_uses_standard_filenames(tmp_path: Path) -> None:
    report = combined_report()
    written = api.write_outputs(report, list(constants.OUTPUT_FORMATS), tmp_path / "out")
    assert set(written) == set(constants.OUTPUT_FORMATS)
    for fmt, path in written.items():
        assert path == tmp_path / "out" / constants.OUTPUT_FILENAMES[fmt]
        assert path.read_text(encoding="utf-8")
    assert load_report(written["json"]) == report
    json.loads(written["cbom"].read_text())
    md = written["md"].read_text()
    assert "`pqcheckup-cbom.json`" in md


def test_write_outputs_rejects_unknown(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown format"):
        api.write_outputs(combined_report(), ["html", "pdf"], tmp_path)
    assert not list(tmp_path.iterdir())


def test_scan_delegates(monkeypatch: pytest.MonkeyPatch) -> None:
    from pqcheckup.net import scan as net_scan

    seen: dict[str, Any] = {}

    def fake_parse(text: str, *, default_port: int = 443, allow_ip: bool = True) -> TargetSpec:
        seen.setdefault("parse", []).append((text, default_port, allow_ip))
        return TargetSpec(text, default_port)

    def fake_scan_endpoints(specs, options, progress=None):  # type: ignore[no-untyped-def]
        seen["specs"] = list(specs)
        return [endpoint("endpoint_pq_default_sucuri")]

    monkeypatch.setattr(net_scan, "parse_target", fake_parse)
    monkeypatch.setattr(net_scan, "scan_endpoints", fake_scan_endpoints)
    options = ScanOptions(tls_port=8443, ip_policy=IpPolicy.PUBLIC_ONLY)
    report = api.scan(["sucuri-edge.example"], options=options)
    assert seen["parse"] == [("sucuri-edge.example", 8443, False)]
    assert seen["specs"] == [TargetSpec("sucuri-edge.example", 8443)]
    assert report.summary.overall_grade.value == "A"
    assert report.code is None


def test_scan_code_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from pqcheckup.code import engine

    calls: list[str] = []

    def fake_scan_code(source, options, progress=None):  # type: ignore[no-untyped-def]
        calls.append(source.label)
        return code_result()

    monkeypatch.setattr(engine, "scan_code", fake_scan_code)
    (tmp_path / "app.py").write_text("print('hi')\n")
    report = api.scan(code_path=tmp_path, options=ScanOptions(code_exclude=("*.md",)))
    assert calls and report.summary.code_grade is not None
    with pytest.raises(FileNotFoundError):
        api.scan_code_path(tmp_path / "missing", ScanOptions())


def test_build_report_and_render_delegate() -> None:
    report = api.build_report([endpoint("endpoint_inconclusive")], None, ScanOptions(), scan_id="X")
    assert report.scan_id == "X"
    assert report.summary.overall_grade.value == "?"
    assert api.render(report, "md").startswith("# Post-Quantum Checkup")
