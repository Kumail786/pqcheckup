"""Cross-workstream ports (frozen contract, coordinator-owned).

``ScannerPort`` is the seam between the web app (workstream D) and the engine (A/B/C). It lives
here, not in ``pqcheckup/web/jobs.py``, so it is frozen with the other contracts and importable
without the ``web`` extra. ``pqcheckup.web.jobs`` re-exports it and provides the default
implementation (delegating to ``pqcheckup.net.scan.scan_endpoint``,
``pqcheckup.code.engine.scan_code`` and ``pqcheckup.risk.engine.build_report``); web tests inject
a golden-data fake.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from pqcheckup.code.sources import CodeSource
from pqcheckup.models import (
    CodeScanResult,
    EndpointResult,
    ProgressFn,
    Report,
    ScanOptions,
    TargetSpec,
)

if TYPE_CHECKING:
    from pqcheckup.net.graph import ConnectionGraph

__all__ = ["ScannerPort"]


@runtime_checkable
class ScannerPort(Protocol):
    def scan_endpoint(
        self, spec: TargetSpec, options: ScanOptions, progress: ProgressFn | None
    ) -> EndpointResult: ...

    def scan_code(
        self, source: CodeSource, options: ScanOptions, progress: ProgressFn | None
    ) -> CodeScanResult: ...

    def build_report(
        self,
        endpoints: Sequence[EndpointResult],
        code: CodeScanResult | None,
        options: ScanOptions,
        *,
        scan_id: str,
    ) -> Report: ...

    def connection_graph(
        self, target: str, options: ScanOptions, *, max_origins: int
    ) -> ConnectionGraph: ...
