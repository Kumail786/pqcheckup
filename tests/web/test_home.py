"""The landing page shows real data only, and its fonts are self-hosted."""

from __future__ import annotations

import re
from datetime import UTC, date, datetime
from pathlib import Path

from pqcheckup.code.classify import LANGUAGES
from pqcheckup.knowledge import load_knowledge
from pqcheckup.report.copy import deadline_when
from pqcheckup.web.home import code_languages, deadline_ledger, proof_numbers, sample_fix
from tests.web.conftest import Web

STATIC = Path(__file__).resolve().parents[2] / "pqcheckup" / "web" / "static"
FONTS = STATIC / "fonts"


def test_ledger_lists_every_tracked_deadline_in_date_order() -> None:
    today = date(2026, 12, 7)
    kb = load_knowledge()
    rows = deadline_ledger(today)
    assert len(rows) == len(kb.deadlines)
    assert [r.iso for r in rows] == sorted(d.date.isoformat() for d in kb.deadlines)
    by_date = {(d.date.isoformat(), d.title.partition(": ")[0]) for d in kb.deadlines}
    assert {(r.iso, r.rule) for r in rows} == by_date
    for row in rows:
        days = (date.fromisoformat(row.iso) - today).days
        assert row.days == days
        assert row.soon == (0 <= days <= 90)
        assert row.source_url.startswith("https://") or not row.source_url


def test_ledger_uses_the_result_page_wording() -> None:
    today = date(2026, 12, 7)
    ordered = sorted(load_knowledge().deadlines, key=lambda d: (d.date, d.id))
    for row, d in zip(deadline_ledger(today), ordered, strict=True):
        assert row.when == deadline_when(d.date.isoformat(), row.days, d.date_text)
        assert row.reported == (d.label == "reported")


def test_proof_numbers_are_counted_not_typed() -> None:
    kb = load_knowledge()
    platforms = {p for r in kb.remediations.values() for p in r.platforms if p != "*"}
    values = [p.value for p in proof_numbers()]
    dated = [d for d in kb.deadlines if not d.date_text.lower().startswith("issued")]
    assert values == [len(dated), len(platforms), len(LANGUAGES), 0]
    assert len(code_languages()) == len(LANGUAGES)


def test_sample_fix_comes_from_the_knowledge_base() -> None:
    fix = sample_fix()
    assert fix is not None
    rem = load_knowledge().remediations["nginx.hybrid"]
    assert fix["added"] == rem.config.strip()
    assert "X25519MLKEM768" in fix["added"]
    assert fix["verify"].startswith("openssl ") and "example.com" in fix["verify"]


def test_deadlines_page_lists_every_real_deadline(web: Web) -> None:
    text = web.client.get("/deadlines").text
    today = datetime.now(UTC).date()
    dated = [
        d
        for d in load_knowledge().deadlines
        if not d.date_text.lower().startswith("issued") or d.date >= today
    ]
    # Every real deadline is on the page (advisories with no deadline are left out), with a
    # "Today" marker and no third-party source links in the ledger.
    assert len(re.findall(r'<li class="ledger-row', text)) == len(dated)
    ledger_html = text[text.index('<ol class="ledger">') :]
    assert 'class="src"><a' not in ledger_html
    assert "Counted from" not in text and ".toml" not in text
    assert f'<time datetime="{today.isoformat()}">' in text
    assert 'action="/scan"' in text  # check your own site from the same page


def test_home_page_stays_short_and_links_the_details(web: Web) -> None:
    text = web.client.get("/").text
    # The full ledger lives on /deadlines; the home page shows the next three and links there.
    assert '<ol class="ledger">' not in text
    assert len(re.findall(r'<span class="d"><time', text)) == 3
    assert 'href="/deadlines"' in text and 'href="/about"' in text
    assert "/blob/main/docs/technical-overview.md" in text
    # The sample fix is still there for developers, folded away.
    assert '<details class="dev-peek">' in text and "nginx.conf" in text
    for proof in proof_numbers():
        assert f'<span class="num">{proof.value}</span>' in text
    # Plain words first: no protocol names in the hero apart from the one developer line.
    hero = text.split('<section class="band hero"', 1)[1].split("</section>", 1)[0]
    plain = re.sub(r'<p class="sample-dev">.*?</p>', "", hero, flags=re.S)
    for jargon in ("ClientHello", "ServerHello", "0x11EC", "X25519MLKEM768", "HEAD request"):
        assert jargon not in plain, jargon


def test_fonts_are_self_hosted_with_licences(web: Web) -> None:
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    woff2 = sorted(FONTS.glob("*.woff2"))
    assert len(woff2) == 4
    for font in woff2:
        assert font.read_bytes()[:4] == b"wOF2"
        assert f'url("/static/fonts/{font.name}")' in css
        assert web.client.get(f"/static/fonts/{font.name}").status_code == 200
    for family in ("InstrumentSans", "InstrumentSerif", "JetBrainsMono"):
        assert "SIL OPEN FONT LICENSE" in (FONTS / f"OFL-{family}.txt").read_text().upper()
    assert css.count("@font-face") == 4 and css.count("font-display: swap") == 4
    assert not re.search(r"url\((?!\"/static/)", css), "every url() must point at /static"
