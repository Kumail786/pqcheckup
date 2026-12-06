"""Report renderers: JSON, HTML, CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown (§7.5-§7.9).

Owner: workstream C. Renderers are imported lazily: ``pqcheckup.risk`` imports
``pqcheckup.report.copy``, and the renderers import ``pqcheckup.risk.grading`` for the rubric.
"""

from __future__ import annotations

from pqcheckup.constants import OUTPUT_FORMATS
from pqcheckup.models import Report

__all__ = ["render", "render_html"]


def render(report: Report, fmt: str) -> str:
    """Render ``report`` as ``fmt`` ∈ ``constants.OUTPUT_FORMATS``; ``ValueError`` otherwise."""
    if fmt not in OUTPUT_FORMATS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(OUTPUT_FORMATS)}")
    if fmt == "html":
        return render_html(report)
    if fmt == "json":
        from pqcheckup.report.json_report import render_json

        return render_json(report)
    if fmt == "cbom":
        from pqcheckup.report.cbom import render_cbom

        return render_cbom(report)
    if fmt == "sarif":
        from pqcheckup.report.sarif import render_sarif

        return render_sarif(report)
    from pqcheckup.report.markdown import render_markdown

    return render_markdown(report)


def render_html(report: Report, *, standalone: bool = True) -> str:
    """Full document with embedded CSS, or (``standalone=False``) a body fragment, no <style>."""
    from pqcheckup.report.html import render_html as _render_html

    return _render_html(report, standalone=standalone)
