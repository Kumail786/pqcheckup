"""Public Python API (IMPLEMENTATION_PLAN.md §4). Owner: workstream C.

Signatures are frozen. Re-exported lazily from ``pqcheckup/__init__.py``. Scanners are imported
inside the functions, so ``import pqcheckup.api`` stays cheap and tests can monkeypatch
``pqcheckup.net.scan`` / ``pqcheckup.code.engine`` / ``pqcheckup.code.sources``.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from os import PathLike
from pathlib import Path

from pqcheckup.constants import OUTPUT_FILENAMES, OUTPUT_FORMATS
from pqcheckup.models import (
    CodeScanResult,
    EndpointResult,
    IpPolicy,
    ProgressFn,
    Report,
    ScanOptions,
    TargetSpec,
)

__all__ = [
    "build_report",
    "render",
    "scan",
    "scan_code_path",
    "scan_connection_graph",
    "scan_endpoints",
    "write_outputs",
]


def scan(
    domains: Sequence[str] = (),
    *,
    code_path: str | PathLike[str] | None = None,
    options: ScanOptions = ScanOptions(),
    progress: ProgressFn | None = None,
) -> Report:
    """Scan ``domains`` (host, host:port or URL) and/or ``code_path``; return the full report.

    Raises ``InvalidTarget`` for unusable domain text and ``FileNotFoundError`` for a missing
    code path. Network failures never raise: they show up as unreachable endpoints.
    """
    from pqcheckup.net.scan import parse_target

    allow_ip = options.ip_policy == IpPolicy.ANY
    specs = [parse_target(d, default_port=options.tls_port, allow_ip=allow_ip) for d in domains]
    code = scan_code_path(code_path, options, progress) if code_path is not None else None
    endpoints = scan_endpoints(specs, options, progress) if specs else []
    return build_report(endpoints, code, options)


def scan_endpoints(
    targets: Sequence[TargetSpec], options: ScanOptions, progress: ProgressFn | None = None
) -> list[EndpointResult]:
    """Scan already-parsed targets (delegates to ``pqcheckup.net.scan.scan_endpoints``)."""
    from pqcheckup.net import scan as net_scan

    return list(net_scan.scan_endpoints(list(targets), options, progress))


def scan_connection_graph(
    domain: str, *, options: ScanOptions = ScanOptions(), max_origins: int = 12
):
    """Scan ``domain`` and the external origins its home page references; grade the weakest link.

    Returns a ``pqcheckup.net.graph.ConnectionGraph``. Delegates to ``pqcheckup.net.graph``.
    """
    from pqcheckup.net.graph import scan_connection_graph as _impl

    return _impl(domain, options, max_origins=max_origins)


def scan_code_path(
    path: str | PathLike[str], options: ScanOptions, progress: ProgressFn | None = None
) -> CodeScanResult:
    """Scan a local directory or ``.zip`` (delegates to ``pqcheckup.code``)."""
    from pqcheckup.code import engine, sources

    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"code path not found: {root}")
    if root.is_file() and root.suffix.lower() == ".zip":
        source = sources.open_zip(root, exclude=options.code_exclude, label=root.name)
    else:
        source = sources.open_directory(root, exclude=options.code_exclude)
    with source:
        return engine.scan_code(source, options, progress)


def build_report(
    endpoints: Sequence[EndpointResult],
    code: CodeScanResult | None,
    options: ScanOptions,
    *,
    scan_id: str | None = None,
    now: datetime | None = None,
) -> Report:
    """Findings, scores, grades, deadlines, remediations (``pqcheckup.risk.engine``)."""
    from pqcheckup.risk import engine

    return engine.build_report(endpoints, code, options, scan_id=scan_id, now=now)


def render(report: Report, fmt: str) -> str:
    """Render ``report`` as ``fmt`` ∈ ``constants.OUTPUT_FORMATS``."""
    from pqcheckup import report as report_pkg

    return report_pkg.render(report, fmt)


def write_outputs(
    report: Report, formats: Sequence[str], out_dir: str | PathLike[str]
) -> dict[str, Path]:
    """Write each format to ``out_dir`` using ``constants.OUTPUT_FILENAMES``; return the paths."""
    unknown = [f for f in formats if f not in OUTPUT_FORMATS]
    if unknown:
        raise ValueError(f"unknown format {unknown[0]!r}; choose from {', '.join(OUTPUT_FORMATS)}")
    wanted = list(dict.fromkeys(formats))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for fmt in wanted:
        if fmt == "md":
            from pqcheckup.report.markdown import render_markdown

            text = render_markdown(report, [OUTPUT_FILENAMES[f] for f in wanted])
        else:
            text = render(report, fmt)
        path = out / OUTPUT_FILENAMES[fmt]
        path.write_text(text, encoding="utf-8")
        written[fmt] = path
    return written
