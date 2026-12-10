"""CLI (§7.10): flags, outputs, terminal summary and exit codes 0-4 (api monkeypatched)."""

from __future__ import annotations

import dataclasses
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pqcheckup import api, cli, constants
from pqcheckup.errors import InvalidTarget
from pqcheckup.models import Context, IpPolicy, Report, ScanOptions
from tests.risk.factories import code_result, endpoint, report_for


class FakeScan:
    def __init__(self, report: Report | Exception) -> None:
        self.result = report
        self.calls: list[dict[str, Any]] = []

    def __call__(self, domains=(), *, code_path=None, options=ScanOptions(), progress=None):  # type: ignore[no-untyped-def]
        self.calls.append({"domains": list(domains), "code_path": code_path, "options": options})
        if progress is not None:
            progress("scanning")
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeScan:
    scan = FakeScan(report_for([endpoint("endpoint_pq_default_legacy")]))
    monkeypatch.setattr(api, "scan", scan)
    return scan


def run(argv: list[str]) -> int:
    return cli.main(argv)


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--version"]) == 0
    assert capsys.readouterr().out.strip() == f"pqcheckup {constants.VERSION}"


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["scan"],
        ["scan", "a.example", "--format", "pdf"],
        ["scan", "a.example", "--format", "html,json", "--out", "-"],
        ["scan", "a.example", "--frameworks", "mars"],
        ["scan", "a.example", "--port", "0"],
        ["scan", "a.example", "--horizon", "2040"],
        ["scan", "a.example", "--fail-on", "severe"],
        ["scan", "a.example", "--timeout", "0"],
        ["code"],
        ["bogus"],
    ],
)
def test_usage_errors(argv: list[str], fake: FakeScan, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(argv) == 2
    assert "pqcheckup: error:" in capsys.readouterr().err
    assert fake.calls == []


def test_scan_writes_default_outputs(
    fake: FakeScan, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert run(["scan", "google.com", "--out", str(out)]) == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(
        [constants.OUTPUT_FILENAMES["html"], constants.OUTPUT_FILENAMES["json"]]
    )
    stdout = capsys.readouterr().out
    assert "google.com:443" in stdout and "Overall grade: B" in stdout
    assert "Top fix: Turn off TLS 1.0 and TLS 1.1" in stdout
    assert "Confirm in official docs before applying" in stdout
    assert constants.OUTPUT_FILENAMES["html"] in stdout
    assert "\033[" not in stdout  # not a TTY
    assert fake.calls[0]["domains"] == ["google.com"]


def test_all_formats_filenames(fake: FakeScan, tmp_path: Path) -> None:
    assert (
        run(["scan", "x.example", "--format", "html,json,cbom,sarif,md", "--out", str(tmp_path)])
        == 0
    )
    assert {p.name for p in tmp_path.iterdir()} == set(constants.OUTPUT_FILENAMES.values())


def test_options_are_passed(fake: FakeScan, tmp_path: Path) -> None:
    argv = [
        "scan",
        "a.example",
        "b.example:8443",
        "--ssh",
        "--port",
        "8443",
        "--ssh-port",
        "2222",
        "--code",
        str(tmp_path),
        "--exclude",
        "vendor/*",
        "--exclude",
        "*.min.js",
        "--shelf-life",
        "7",
        "--horizon",
        "2035",
        "--frameworks",
        "sama,pci",
        "--public-only",
        "--no-realistic",
        "--timeout",
        "3",
        "--no-snippets",
        "--quiet",
        "--out",
        str(tmp_path / "o"),
    ]
    assert run(argv) == 0
    call = fake.calls[0]
    opts: ScanOptions = call["options"]
    assert call["domains"] == ["a.example", "b.example:8443"]
    assert call["code_path"] == str(tmp_path)
    assert (opts.ssh, opts.tls_port, opts.ssh_port) == (True, 8443, 2222)
    assert opts.code_exclude == ("vendor/*", "*.min.js")
    assert (opts.shelf_life_years, opts.horizon_year) == (7.0, 2035)
    assert opts.frameworks == ("sama", "pci")
    assert opts.ip_policy == IpPolicy.PUBLIC_ONLY
    assert opts.realistic_probe is False and opts.include_snippets is False
    assert opts.timeout_s == 3.0


def test_quiet_prints_nothing(
    fake: FakeScan, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(["scan", "a.example", "--quiet", "--out", str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_out_dash_writes_one_format_to_stdout(
    fake: FakeScan,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "a.example", "--format", "json", "--out", "-"]) == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["summary"]["overall_grade"] == "B"
    assert "Overall grade: B" in captured.err  # summary moves to stderr
    assert not list(tmp_path.iterdir())


def test_fail_on(fake: FakeScan, tmp_path: Path) -> None:
    # google golden: a high WEAK finding (legacy TLS), nothing critical
    assert run(["scan", "a", "--fail-on", "high", "--out", str(tmp_path), "--quiet"]) == 1
    assert run(["scan", "a", "--fail-on", "critical", "--out", str(tmp_path), "--quiet"]) == 0
    assert run(["scan", "a", "--fail-on", "none", "--out", str(tmp_path), "--quiet"]) == 0


def test_fail_on_ignores_test_context_and_low_confidence() -> None:
    report = report_for([], code_result())
    assert cli.fail_on_hit(report, "critical")
    code = code_result()
    soft = [
        dataclasses.replace(f, context=Context.TEST) if f.severity.value == "critical" else f
        for f in code.findings
    ]
    softer = report_for([], dataclasses.replace(code, findings=soft))
    assert not cli.fail_on_hit(softer, "critical")
    assert not cli.fail_on_hit(report_for([endpoint("endpoint_pq_default_sucuri")]), "medium")


def test_nothing_scanned_exit_3_still_writes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    down = dataclasses.replace(endpoint("endpoint_inconclusive"), tls=None, cert=None)
    monkeypatch.setattr(api, "scan", FakeScan(report_for([down])))
    assert run(["scan", "down.example", "--out", str(tmp_path)]) == 3
    assert (tmp_path / constants.OUTPUT_FILENAMES["html"]).is_file()
    assert "nothing could be scanned" in capsys.readouterr().err


def test_missing_code_path_exit_3(fake: FakeScan, tmp_path: Path) -> None:
    assert run(["code", str(tmp_path / "nope"), "--out", str(tmp_path)]) == 3
    assert run(["scan", "--code", str(tmp_path / "nope"), "--out", str(tmp_path)]) == 3
    assert fake.calls == []


def test_code_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    scan = FakeScan(report_for([], code_result()))
    monkeypatch.setattr(api, "scan", scan)
    out = tmp_path / "o"
    assert run(["code", str(tmp_path), "--format", "sarif", "--out", str(out), "--quiet"]) == 0
    assert scan.calls[0]["domains"] == [] and scan.calls[0]["code_path"] == str(tmp_path)
    assert (out / constants.OUTPUT_FILENAMES["sarif"]).is_file()
    assert run(["code", str(tmp_path), "--fail-on", "high", "--out", str(out), "--quiet"]) == 1


def test_invalid_target_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(api, "scan", FakeScan(InvalidTarget("not a host: ::bad")))
    assert run(["scan", "::bad"]) == 2
    assert "not a host" in capsys.readouterr().err


def test_internal_error_exit_4(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(api, "scan", FakeScan(RuntimeError("boom")))
    monkeypatch.delenv("PQCHECKUP_DEBUG", raising=False)
    assert run(["scan", "a.example"]) == 4
    err = capsys.readouterr().err
    assert "boom" in err and "Traceback" not in err and "PQCHECKUP_DEBUG=1" in err
    monkeypatch.setenv("PQCHECKUP_DEBUG", "1")
    assert run(["scan", "a.example"]) == 4
    assert "Traceback" in capsys.readouterr().err


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_color_only_on_tty_without_no_color(monkeypatch: pytest.MonkeyPatch) -> None:
    report = report_for([endpoint("endpoint_pq_default_legacy")])
    monkeypatch.delenv("NO_COLOR", raising=False)
    tty = _Tty()
    cli.print_summary(report, {}, tty)
    assert "\033[" in tty.getvalue()
    monkeypatch.setenv("NO_COLOR", "1")
    tty = _Tty()
    cli.print_summary(report, {}, tty)
    assert "\033[" not in tty.getvalue()
    plain = io.StringIO()
    monkeypatch.delenv("NO_COLOR", raising=False)
    cli.print_summary(report, {}, plain)
    assert "\033[" not in plain.getvalue()
    assert "Top fix:" in plain.getvalue()


def test_python_dash_m(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "pqcheckup", "--version"],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
        timeout=60,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"pqcheckup {constants.VERSION}"


def test_mcp_command_runs_the_same_server(monkeypatch: pytest.MonkeyPatch) -> None:
    from pqcheckup.mcp import server

    calls: list[str] = []
    monkeypatch.setattr(server, "main", lambda: calls.append("ran"))
    assert cli.main(["mcp"]) == cli.EXIT_OK
    assert calls == ["ran"]


def test_mcp_command_without_the_mcp_package(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from pqcheckup.mcp import server

    def missing() -> None:
        raise SystemExit("The MCP server needs the 'mcp' package (>=2).")

    monkeypatch.setattr(server, "main", missing)
    assert cli.main(["mcp"]) == cli.EXIT_USAGE
    assert "needs the 'mcp' package" in capsys.readouterr().err
