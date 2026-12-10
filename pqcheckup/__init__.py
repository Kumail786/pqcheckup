"""Post-Quantum Checkup: post-quantum readiness checks for websites, SSH, certificates and code.

The public API (``scan``, ``build_report``, ``render`` ...) lives in :mod:`pqcheckup.api` and is
re-exported here lazily (PEP 562), so ``import pqcheckup.models`` never drags in the scanners and
subpackages can import the contracts without circular imports.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

__version__ = "0.1.1"

_API_NAMES = frozenset(
    {
        "scan",
        "scan_endpoints",
        "scan_code_path",
        "scan_connection_graph",
        "build_report",
        "render",
        "write_outputs",
    }
)

__all__ = [
    "__version__",
    "build_report",
    "render",
    "scan",
    "scan_code_path",
    "scan_connection_graph",
    "scan_endpoints",
    "write_outputs",
]

if TYPE_CHECKING:
    from pqcheckup.api import (
        build_report,
        render,
        scan,
        scan_code_path,
        scan_connection_graph,
        scan_endpoints,
        write_outputs,
    )


def __getattr__(name: str) -> Any:
    if name in _API_NAMES:
        from pqcheckup import api

        return getattr(api, name)
    raise AttributeError(f"module 'pqcheckup' has no attribute {name!r}")
