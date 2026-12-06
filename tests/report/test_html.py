"""HTML report (§7.6): structure, safety, escaping and copy rules."""

from __future__ import annotations

import re

import pytest

from pqcheckup.report import copy, render, render_html
from pqcheckup.report.html import SECTION_IDS, report_css
from tests.conftest import golden_stems
from tests.risk.factories import (
    INJECT,
    combined_report,
    golden_report,
    injected_endpoint,
    report_for,
)

ALL = ["combined", *golden_stems()]


def _report(name: str):
    return combined_report() if name == "combined" else golden_report(name)


def _visible_text(doc: str) -> str:
    doc = re.sub(r"<style>.*?</style>", " ", doc, flags=re.S)
    return re.sub(r"<[^>]+>", " ", doc)


@pytest.mark.parametrize("name", ALL)
def test_section_order(name: str) -> None:
    doc = render_html(_report(name))
    ids = re.findall(r'<section id="([a-z]+)"', doc)
    assert ids == list(SECTION_IDS)
    assert doc.index("<header") < doc.index('<section id="summary"') < doc.index("<footer")


@pytest.mark.parametrize("name", ALL)
def test_safe_output(name: str) -> None:
    doc = render_html(_report(name))
    lower = doc.lower()
    assert "<script" not in lower
    assert "style=" not in lower
    assert not re.search(r"\son[a-z]+\s*=", lower)
    assert "src=" not in lower
    assert "<link" not in lower and "<img" not in lower and "<iframe" not in lower
    assert "@import" not in lower and "url(" not in lower
    anchors = re.findall(r"<a\s[^>]*>", doc)
    assert anchors
    for a in anchors:
        assert 'rel="noopener noreferrer"' in a
        href = re.search(r'href="([^"]*)"', a)
        assert href and (href.group(1).startswith("#") or href.group(1).startswith("https://"))


def test_standalone_and_fragment() -> None:
    report = combined_report()
    full = render_html(report)
    assert full.startswith("<!DOCTYPE html>")
    assert full.count("<style>") == 1 and report_css() in full
    assert render(report, "html") == full
    frag = render_html(report, standalone=False)
    assert "<style" not in frag and "<html" not in frag and "<head>" not in frag
    assert frag.startswith('<div class="pqck-report">')


def test_print_css() -> None:
    css = report_css()
    assert "@media print" in css
    assert "break-inside: avoid" in css
    assert "attr(href)" in css
    assert "break-before: page" in css


def test_injected_values_are_escaped() -> None:
    report = report_for([injected_endpoint()])
    doc = render_html(report)
    assert INJECT not in doc
    assert "<script" not in doc.lower()
    assert "onerror=" not in doc.replace("onerror=alert", "")  # only inside escaped text
    assert "&lt;script&gt;x&lt;/script&gt;" in doc
    assert not re.search(r"<img\b", doc)
    frag = render_html(report, standalone=False)
    assert INJECT not in frag


def test_raw_probe_log_in_details() -> None:
    doc = render_html(golden_report("endpoint_pq_default_legacy"))
    assert "<details><summary>Raw probe log</summary>" in doc
    assert "control:x25519" in doc


@pytest.mark.parametrize("name", ALL)
def test_copy_rules(name: str) -> None:
    report = _report(name)
    text = _visible_text(render_html(report)).lower()
    assert "quantum-safe" not in text and "quantum safe" not in text
    assert "compliant" not in text
    if any(f.rule_id == "CERT-QV-SIG" for f in report.findings):
        assert "nothing to change today" in text
    if any(d.label for d in report.deadlines):
        assert "(reported)" in text


@pytest.mark.parametrize("name", ALL)
def test_every_card_has_a_verification_label(name: str) -> None:
    doc = render_html(_report(name))
    cards = re.findall(r'<article class="card".*?</article>', doc, flags=re.S)
    assert len(cards) == len(_report(name).remediations)
    for card in cards:
        assert copy.VERIFIED_PREFIX in card or copy.CONFIRM_LABEL in card
        if "<pre>" in card:
            assert "Snippet" in card


def test_header_shows_grades_and_scan_id() -> None:
    report = combined_report()
    doc = render_html(report)
    header = doc[doc.index("<header") : doc.index("</header>")]
    assert report.scan_id in header
    assert "6 Dec 2026, 12:00 UTC" in header
    for key in report.summary.domain_grades:
        assert key in header


def test_grading_rows_highlighted() -> None:
    doc = render_html(golden_report("endpoint_weak_cert"))
    grading = doc[doc.index('<section id="grading"') :]
    assert '<tr class="hit"><td><code>CAP-CERT-BROKEN</code>' in grading
    assert '<tr class="hit"><td><code>pq_default</code>' in grading
