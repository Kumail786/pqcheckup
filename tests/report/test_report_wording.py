"""Report wording fixed after the claims audit: handshake time, negotiated suite, trust wording,
web vs CLI hints and the deadline scope sentence."""

from __future__ import annotations

import dataclasses

import pytest

from pqcheckup.models import ScanOptions
from pqcheckup.report import AUDIENCES, render, render_html, scanned_at
from tests.risk.factories import endpoint, golden_report, report_for

SSH_CLI = "SSH was not scanned. Use <code>--ssh</code> to include it."
SSH_WEB = "SSH was not scanned. Tick “Also check the SSH server” to include it."
SHELF_CLI = "Tell us how long your data must stay secret (--shelf-life) to flag urgent"
SHELF_WEB = "(the “How long must data sent to this site stay secret?” option)"


def test_header_shows_handshake_time_not_build_time() -> None:
    ep = dataclasses.replace(
        endpoint("endpoint_pq_default_legacy"), scanned_at="2026-11-30T08:15:00Z"
    )
    report = report_for([ep])
    assert report.generated_at != ep.scanned_at
    assert scanned_at(report) == "2026-11-30T08:15:00Z"
    doc = render_html(report)
    header = doc[doc.index("<header") : doc.index("</header>")]
    assert "Scanned 30 Nov 2026, 08:15 UTC." in header


def test_scanned_at_is_earliest_endpoint_or_build_time_for_code() -> None:
    a = dataclasses.replace(
        endpoint("endpoint_pq_default_legacy"), scanned_at="2026-12-01T10:00:00Z"
    )
    b = dataclasses.replace(endpoint("endpoint_weak_cert"), scanned_at="2026-12-01T09:59:00Z")
    assert scanned_at(report_for([a, b])) == "2026-12-01T09:59:00Z"
    code = golden_report("code_result_mixed")
    assert scanned_at(code) == code.generated_at


def test_cipher_table_is_labelled_negotiated() -> None:
    doc = render_html(golden_report("endpoint_pq_default_legacy"))
    inventory = doc[doc.index('<section id="inventory"') :]
    assert "<h3>Negotiated cipher suite</h3>" in inventory
    assert "<h3>Cipher suites</h3>" not in inventory
    assert "TLS_AES_256_GCM_SHA384" in inventory


@pytest.mark.parametrize(
    ("stem", "sentence"),
    [
        ("endpoint_pq_default_legacy", "<p>Trusted by the standard public CA list.</p>"),
        ("endpoint_weak_cert", "<p>Not trusted by the standard public CA list.</p>"),
    ],
)
def test_certificate_trust_wording(stem: str, sentence: str) -> None:
    doc = render_html(golden_report(stem))
    assert sentence in doc
    assert "by browsers." not in doc


def test_cli_wording_is_the_default() -> None:
    report = golden_report("endpoint_pq_default_legacy")
    doc = render_html(report)
    assert doc == render_html(report, audience="cli") == render(report, "html")
    assert SSH_CLI in doc and SHELF_CLI in doc
    assert SSH_WEB not in doc and SHELF_WEB not in doc


@pytest.mark.parametrize("standalone", [True, False])
def test_web_wording_names_the_form_options(standalone: bool) -> None:
    report = golden_report("endpoint_pq_default_legacy")
    doc = render_html(report, standalone=standalone, audience="web")
    assert SSH_WEB in doc and SHELF_WEB in doc
    assert "--ssh" not in doc and "--shelf-life" not in doc
    assert render(report, "html", audience="web") == render_html(report, audience="web")


def test_web_wording_for_code_uploads_names_no_missing_option() -> None:
    doc = render_html(golden_report("code_result_mixed"), standalone=False, audience="web")
    assert "<p>SSH was not scanned.</p>" in doc
    assert "Code uploads do not ask how long your data must stay secret" in doc
    assert "Tick" not in doc and "--ssh" not in doc and "--shelf-life" not in doc


def test_scanned_ssh_and_given_shelf_life_need_no_hint() -> None:
    report = golden_report("endpoint_classical_ssh_pq", ScanOptions(ssh=True, shelf_life_years=7.5))
    for audience in AUDIENCES:
        doc = render_html(report, audience=audience)
        assert "SSH was not scanned" not in doc
        assert "You said your data must stay secret for 7.5 years." in doc


def test_unknown_audience_is_refused() -> None:
    report = golden_report("endpoint_pq_default_legacy")
    with pytest.raises(ValueError, match="audience"):
        render_html(report, audience="email")
    with pytest.raises(ValueError, match="audience"):
        render(report, "json", audience="email")


def test_deadline_scope_sentence_says_deadlines_are_filtered() -> None:
    doc = render_html(golden_report("endpoint_pq_default_legacy"))
    assert "Showing deadlines from every framework we track that relate to this result." in doc
    assert "Showing every framework we track." not in doc
