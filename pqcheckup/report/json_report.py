"""Report JSON (IMPLEMENTATION_PLAN.md §7.5). Owner: workstream C.

``serialization.dumps`` of the report, with ``options.ca_file`` and ``options.user_agent``
removed (§7.5: local-only settings never leave the machine). Both fields have defaults, so
``serialization.load_report`` still round-trips the output.
"""

from __future__ import annotations

import json
from typing import Any

from pqcheckup.models import Report
from pqcheckup.serialization import to_jsonable

__all__ = ["EXCLUDED_OPTIONS", "render_json", "report_dict"]

EXCLUDED_OPTIONS = ("ca_file", "user_agent")


def report_dict(report: Report) -> dict[str, Any]:
    data: dict[str, Any] = to_jsonable(report)
    for key in EXCLUDED_OPTIONS:
        data["options"].pop(key, None)
    return data


def render_json(report: Report) -> str:
    """Same formatting as ``serialization.dumps`` (indent 2, UTF-8, no NaN)."""
    return json.dumps(report_dict(report), indent=2, ensure_ascii=False, allow_nan=False)
