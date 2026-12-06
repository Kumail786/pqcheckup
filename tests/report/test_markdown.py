"""Markdown summary (§7.9): at most 80 lines with the required parts."""

from __future__ import annotations

import dataclasses

from pqcheckup.report import render
from pqcheckup.report.markdown import MAX_LINES, md_escape, render_markdown
from tests.risk.factories import (
    INJECT,
    all_endpoints,
    code_result,
    combined_report,
    injected_endpoint,
    report_for,
)


def test_parts_present_and_short() -> None:
    report = combined_report()
    text = render_markdown(report, ["pqcheckup-report.html", "pqcheckup-summary.md"])
    lines = text.splitlines()
    assert len(lines) <= MAX_LINES
    assert "| Target | Grade | Verdict |" in text
    assert "| google.com:443 | **B** |" in text
    assert "## Top findings" in text and "## Top actions" in text
    assert "## Next deadlines" in text and "## Files" in text
    assert "`pqcheckup-report.html`" in text
    actions = text.split("## Top actions")[1].split("##")[0]
    assert "Verified against official documentation" in actions or "Confirm in official" in actions
    assert "(reported)" in text
    assert render(report, "md") == render_markdown(report)


def test_many_targets_still_fit() -> None:
    eps = [
        dataclasses.replace(ep, host=f"h{i}-{ep.host}") for i in range(8) for ep in all_endpoints()
    ]
    text = render_markdown(report_for(eps, code_result()), ["a", "b", "c", "d", "e"])
    assert len(text.splitlines()) <= MAX_LINES
    assert "more" in text


def test_escaping() -> None:
    assert md_escape("a|b\nc <b>") == "a\\|b c &lt;b&gt;"
    text = render_markdown(report_for([injected_endpoint()]))
    assert INJECT not in text and "<script" not in text
