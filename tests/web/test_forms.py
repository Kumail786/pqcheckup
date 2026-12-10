"""Audit lead form, honeypot, limits, and the pqcheckup-admin CLI."""

from __future__ import annotations

import csv
import io
import logging
from collections.abc import Callable

import pytest

from pqcheckup.web import admin
from tests.web.conftest import Web

LEAD = {
    "name": "Aisha Khan",
    "email": "aisha@bank.example.com",
    "company": "Example Bank",
    "country": "PK",
    "role": "CISO",
    "domains": "bank.example.com, api.bank.example.com",
    "frameworks": ["pci", "sama"],
    "budget": "3-10k",
    "message": "We need PCI 12.3.3 evidence.",
    "consent": "on",
}


def test_audit_form_prefilled_from_scan(web: Web) -> None:
    scan_id = web.scan_id("shop.example.org")
    text = web.client.get(f"/audit?scan={scan_id}").text
    assert f'name="scan_id" value="{scan_id}"' in text
    assert 'value="shop.example.org"' in text
    assert "Our post-quantum readiness grade for shop.example.org is B." in text


def test_audit_prefill_ignores_bad_ids(web: Web) -> None:
    text = web.client.get("/audit?scan=../../etc").text
    assert 'name="scan_id" value=""' in text


def test_lead_is_stored(web: Web) -> None:
    scan_id = web.scan_id()
    response = web.post("/audit", {**LEAD, "scan_id": scan_id})
    assert response.status_code == 303
    assert response.headers["location"] == "/audit/thanks"
    leads = web.ctx.db.list_leads()
    assert len(leads) == 1
    lead = leads[0]
    assert (lead.name, lead.email, lead.company, lead.country) == (
        "Aisha Khan",
        "aisha@bank.example.com",
        "Example Bank",
        "PK",
    )
    assert lead.frameworks == "sama,pci" or lead.frameworks == "pci,sama"
    assert lead.budget == "3-10k" and lead.scan_id == scan_id and lead.consent is True
    assert web.ctx.db.event_counts()["lead_submitted"] == 1
    assert web.client.get("/audit/thanks").status_code == 200


def test_honeypot_rejects_silently(web: Web) -> None:
    response = web.post("/audit", {**LEAD, "website": "http://spam.example"})
    assert response.status_code == 303
    assert web.ctx.db.list_leads() == []


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("name", "", "your name"),
        ("email", "not-an-email", "valid email"),
        ("consent", "", "tick the box"),
    ],
)
def test_lead_validation(web: Web, field: str, value: str, message: str) -> None:
    response = web.post("/audit", {**LEAD, field: value})
    assert response.status_code == 400
    assert message in response.text
    assert web.ctx.db.list_leads() == []
    # The form keeps what was typed (escaped).
    assert "Example Bank" in response.text


def test_unknown_choices_are_dropped(web: Web) -> None:
    web.post("/audit", {**LEAD, "country": "XX", "budget": "1000000", "frameworks": ["evil"]})
    lead = web.ctx.db.list_leads()[0]
    assert (lead.country, lead.budget, lead.frameworks) == ("", "", "")


def test_lead_fields_are_length_capped(web: Web) -> None:
    web.post("/audit", {**LEAD, "domains": "d" * 2000, "message": "m" * 5000})
    lead = web.ctx.db.list_leads()[0]
    assert len(lead.domains) == 500 and len(lead.message) == 2000


def test_form_rate_limit(make_web: Callable[..., Web]) -> None:
    web = make_web(rate_form_hour=5)
    for _ in range(5):
        assert web.post("/audit", LEAD).status_code == 303
    assert web.post("/audit", LEAD).status_code == 429
    assert len(web.ctx.db.list_leads()) == 5


def test_lead_data_never_logged(web: Web, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        web.post("/audit", LEAD)
        web.post("/audit", {**LEAD, "website": "bot"})
    assert "aisha" not in caplog.text.lower()
    assert "Example Bank" not in caplog.text


def test_lead_output_is_escaped(web: Web) -> None:
    response = web.post("/audit", {**LEAD, "name": "<script>alert(1)</script>", "email": "bad"})
    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text


# --------------------------------------------------------------------------- admin CLI
def test_admin_leads_list_and_csv(web: Web, capsys: pytest.CaptureFixture[str]) -> None:
    web.post("/audit", {**LEAD, "company": '=HYPERLINK("http://x")'})
    db_path = web.ctx.settings.db_path
    assert admin.main(["--db", db_path, "leads", "list"]) == 0
    out = capsys.readouterr().out
    assert "Aisha Khan <aisha@bank.example.com>" in out
    assert admin.main(["--db", db_path, "leads", "export", "--csv"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows[0]["email"] == "aisha@bank.example.com"
    assert rows[0]["company"].startswith("'=")  # formula injection neutralised


def test_admin_blocklist_and_stats(
    web: Web, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PQCHECKUP_TMP_DIR", web.ctx.settings.tmp_dir)
    web.scan_id("www.manual.example.org")
    db_path = web.ctx.settings.db_path
    assert admin.main(["--db", db_path, "blocklist", "add", "Manual.Example.org"]) == 0
    assert "deleted 1 result" in capsys.readouterr().out
    assert web.scan("sub.manual.example.org").status_code == 403
    admin.main(["--db", db_path, "blocklist", "list"])
    assert "manual.example.org" in capsys.readouterr().out
    admin.main(["--db", db_path, "blocklist", "remove", "manual.example.org"])
    assert "removed manual.example.org" in capsys.readouterr().out
    assert web.scan("sub.manual.example.org").status_code == 303
    admin.main(["--db", db_path, "stats"])
    out = capsys.readouterr().out
    assert "endpoint:done" in out and "scan_created" in out
    admin.main(["--db", db_path, "purge", "--domain", "manual.example.org"])
    assert "deleted 1 stored result" in capsys.readouterr().out
    admin.main(["--db", db_path, "purge"])
    assert "code_scans" in capsys.readouterr().out


def test_admin_rejects_bad_domain(web: Web) -> None:
    with pytest.raises(SystemExit):
        admin.main(["--db", web.ctx.settings.db_path, "blocklist", "add", "10.0.0.1"])
