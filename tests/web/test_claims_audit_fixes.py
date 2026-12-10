"""Fixes from the claims audit (Dec 2026).

* IP hashes are gone from every table after 24 hours; views count as "creator" only until then.
* Usage events lose their link to a result after 24 hours; the counts stay.
* A re-filtered or cache-reused result keeps the original scan time and expiry, never serves as
  fresh cache, and pages show when the handshakes ran.
* Every /r/ and /c/ response says noindex, nofollow, and robots.txt lets crawlers see it.
* ``pqcheckup-admin leads delete`` / ``results delete``.
* Logs name results by a short hash, never by their id.
* Web code results keep no matched source text (evidence values).
* The /about probe descriptions match what the scanner sends.
"""

from __future__ import annotations

import io
import json
import logging
import re
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from pqcheckup.net import mlkem_share
from pqcheckup.web import admin, content
from pqcheckup.web.jobs import handshake_time, new_scan_id
from pqcheckup.web.security import ROBOTS_NOINDEX, ip_hash, log_ref
from pqcheckup.web.views import format_ts
from tests.web.conftest import Web, make_zip

ROOT = Path(__file__).resolve().parents[2]
IP_A = {"Fly-Client-IP": "203.0.113.5"}
IP_B = {"Fly-Client-IP": "198.51.100.9"}
DAY = 86400.0
LEAD = {
    "name": "Aisha Khan",
    "email": "aisha@bank.example.com",
    "company": "Example Bank",
    "consent": "on",
}
CONFIG_VALUE = "X25519:prime256v1:secp384r1"  # golden code result: an nginx directive value


class Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def _at(web: Web, ts: float) -> None:
    web.ctx.jobs.clock = lambda: ts


def _dump(web: Web) -> str:
    """Every value in every table, as text."""
    with web.ctx.db.connect() as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        return "\n".join(
            str(tuple(row))
            for table in tables
            for row in conn.execute(f'SELECT * FROM "{table}"')  # noqa: S608 - names from schema
        )


def _event_refs(web: Web) -> list[tuple[str, str | None]]:
    with web.ctx.db.connect() as conn:
        return [(r[0], r[1]) for r in conn.execute("SELECT type, ref FROM events ORDER BY rowid")]


def _refilter(web: Web, scan_id: str, headers: dict[str, str] | None = None) -> str:
    response = web.post(f"/r/{scan_id}/situation", {"situation": ["pci"]}, headers=headers)
    assert response.status_code == 303, response.text[:300]
    return str(response.headers["location"]).removeprefix("/r/")


def _admin(web: Web, *argv: str, stdin: io.StringIO | None = None) -> int:
    return admin.main(["--db", web.ctx.settings.db_path, *argv], stdin=stdin or io.StringIO())


# --------------------------------------------------------------------------- 1. IP hashes
def test_ip_hash_is_gone_from_every_table_after_24_hours(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly")
    t0 = time.time()
    scan_id = web.scan_id("hash.example.org", headers=IP_A)
    web.client.get(f"/r/{scan_id}", headers=IP_A)
    _refilter(web, scan_id, IP_A)
    assert web.upload(make_zip(), headers=IP_A).status_code == 303
    assert web.post("/audit", {**LEAD, "scan_id": scan_id}, headers=IP_A).status_code == 303
    assert web.post("/opt-out", {"domain": "owner.example.com"}, headers=IP_A).status_code == 200
    digest = ip_hash(web.ctx.settings, "203.0.113.5")
    assert digest in _dump(web)

    _at(web, t0 + DAY - 60)
    counts = web.ctx.jobs.cleanup_once()
    assert counts["requester_hashes"] == 0
    assert digest in _dump(web)  # still inside the 24 hours

    _at(web, t0 + DAY + 60)
    counts = web.ctx.jobs.cleanup_once()
    assert counts["requester_hashes"] >= 2 and counts["rate_events"] >= 1
    dump = _dump(web)
    assert digest not in dump and "203.0.113.5" not in dump
    # Not even as leftovers in the file: secure_delete zeroes old values, the WAL is truncated.
    db_file = Path(web.ctx.settings.db_path)
    for path in (db_file, db_file.with_name(db_file.name + "-wal")):
        if path.exists():
            assert digest.encode() not in path.read_bytes(), path.name
    row = web.ctx.db.get_scan(scan_id)
    assert row is not None and row.requester_hash == "" and row.state == "done"
    assert web.client.get(f"/r/{scan_id}").status_code == 200  # the result itself stays


def test_creator_views_only_counted_within_24_hours(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly")
    t0 = time.time()
    scan_id = web.scan_id("views.example.org", headers=IP_A)
    web.client.get(f"/r/{scan_id}", headers=IP_A)
    web.client.get(f"/r/{scan_id}", headers=IP_B)
    _at(web, t0 + DAY + 60)  # before any cleanup pass: the age alone decides
    web.client.get(f"/r/{scan_id}", headers=IP_A)
    web.ctx.jobs.cleanup_once()
    web.client.get(f"/r/{scan_id}", headers=IP_A)
    counts = web.ctx.db.event_counts()
    assert counts["result_view_creator"] == 1
    assert counts["result_view_other"] == 3


def test_refilter_of_an_old_result_stores_no_ip_hash(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly")
    t0 = time.time()
    old = web.scan_id("old.example.org", headers=IP_A)
    fresh = _refilter(web, old, IP_A)
    assert web.ctx.db.get_scan(fresh).requester_hash != ""  # type: ignore[union-attr]
    _at(web, t0 + 2 * DAY)
    later = _refilter(web, old, IP_A)
    assert web.ctx.db.get_scan(later).requester_hash == ""  # type: ignore[union-attr]


# --------------------------------------------------------------------------- 2. events
def test_event_refs_unlinked_after_24_hours_counts_kept(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly")
    t0 = time.time()
    scan_id = web.scan_id("events.example.org", headers=IP_A)
    web.client.get(f"/r/{scan_id}", headers=IP_A)
    web.client.get(f"/r/{scan_id}/report.json")
    web.post("/audit", {**LEAD, "scan_id": scan_id})
    before = web.ctx.db.event_counts()
    assert all(ref == scan_id for _, ref in _event_refs(web))

    _at(web, t0 + DAY + 60)
    web.client.get(f"/r/{scan_id}", headers=IP_B)  # a new event, inside its own 24 hours
    counts = web.ctx.jobs.cleanup_once()
    assert counts["event_refs"] == sum(before.values())
    refs = _event_refs(web)
    assert refs[-1] == ("result_view_other", scan_id)
    assert all(ref is None for _, ref in refs[:-1])
    after = web.ctx.db.event_counts()
    assert after == {**before, "result_view_other": before.get("result_view_other", 0) + 1}


# --------------------------------------------------------------------------- 3. stale results
def test_refilter_keeps_original_times_and_expiry(make_web: Callable[..., Web]) -> None:
    web = make_web()
    t0 = time.time()
    original = web.scan_id("expiry.example.org")
    _at(web, t0 + 30 * DAY)
    copy_id = _refilter(web, original)
    a, b = web.ctx.db.get_scan(original), web.ctx.db.get_scan(copy_id)
    assert a is not None and b is not None and b.state == "done"
    assert (b.created_at, b.finished_at) == (a.created_at, a.finished_at)

    _at(web, t0 + 90 * DAY - 3600)
    web.ctx.jobs.cleanup_once()
    assert web.ctx.db.get_scan(copy_id) is not None
    _at(web, t0 + 90 * DAY + 60)
    assert web.ctx.jobs.cleanup_once()["endpoint_scans"] == 2  # both go together
    assert web.ctx.db.get_scan(original) is None and web.ctx.db.get_scan(copy_id) is None


def test_refiltered_old_result_never_serves_as_fresh_cache(make_web: Callable[..., Web]) -> None:
    web = make_web()
    t0 = time.time()
    web.scan_id("stale.example.org")
    first = web.scan_id("stale.example.org")  # within the hour: cache
    assert len(web.scanner.endpoint_calls) == 1
    _at(web, t0 + 2 * 3600)
    _refilter(web, first)
    web.scan_id("stale.example.org")
    assert len(web.scanner.endpoint_calls) == 2  # a fresh scan, not the 2-hour-old handshakes


def test_cache_checks_the_stored_handshake_time(web: Web) -> None:
    scan_id = web.scan_id("legacy.example.org")
    row = web.ctx.db.get_scan(scan_id)
    assert row is not None and row.raw_json is not None
    # A row saved before this fix: finished "now" but holding 2-hour-old handshakes.
    raw = json.loads(row.raw_json)
    raw["scanned_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 7200))
    with web.ctx.db.connect() as conn:
        conn.execute("UPDATE scans SET raw_json = ? WHERE id = ?", (json.dumps(raw), scan_id))
    web.scan_id("legacy.example.org")
    assert len(web.scanner.endpoint_calls) == 2


def test_result_page_shows_when_the_handshakes_ran(make_web: Callable[..., Web]) -> None:
    web = make_web()
    t0 = time.time()
    scan_id = web.scan_id("when.example.org")
    row = web.ctx.db.get_scan(scan_id)
    assert row is not None
    ran = handshake_time(row)
    assert ran is not None
    _at(web, t0 + 3 * 3600)
    copy_id = _refilter(web, scan_id)
    page = web.client.get(f"/r/{copy_id}").text
    assert format_ts(ran) in page
    assert format_ts(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0 + 3 * 3600))) not in page


# --------------------------------------------------------------------------- 4. indexing
def test_every_result_response_is_noindex_nofollow(web: Web) -> None:
    scan_id = web.scan_id()
    code_id = str(web.upload(make_zip()).headers["location"]).removeprefix("/c/")
    paths = [
        f"/r/{scan_id}",
        f"/api/r/{scan_id}/status",
        f"/r/{scan_id}/report.html",
        f"/r/{scan_id}/report.json",
        f"/r/{scan_id}/cbom.json",
        f"/c/{code_id}",
        f"/api/c/{code_id}/status",
        f"/c/{code_id}/report.html",
        f"/c/{code_id}/report.json",
        f"/c/{code_id}/cbom.json",
        f"/c/{code_id}/results.sarif",
        "/r/" + "Z" * 22,  # unknown id: 404
        "/c/not-an-id",
        "/api/r/" + "Z" * 22 + "/status",
    ]
    for path in paths:
        response = web.client.get(path)
        assert response.headers.get("x-robots-tag") == ROBOTS_NOINDEX, path
    redirect = web.post(f"/r/{scan_id}/situation", {"situation": ["pci"]})
    assert redirect.status_code == 303
    assert redirect.headers["x-robots-tag"] == ROBOTS_NOINDEX
    for path in (f"/r/{scan_id}", f"/c/{code_id}"):
        assert '<meta name="robots" content="noindex, nofollow">' in web.client.get(path).text
    assert "x-robots-tag" not in web.client.get("/").headers
    robots = web.client.get("/robots.txt").text
    assert "/r/" not in robots and "/c/" not in robots and "Disallow: /api/" in robots


# --------------------------------------------------------------------------- 5. admin deletes
def test_admin_leads_delete(web: Web, capsys: pytest.CaptureFixture[str]) -> None:
    scan_id = web.scan_id("lead.example.org")
    web.post("/audit", {**LEAD, "scan_id": scan_id})
    web.post("/audit", {**LEAD, "name": "Other Person", "email": "other@example.com"})
    lead = next(x for x in web.ctx.db.list_leads() if x.name == "Aisha Khan")
    capsys.readouterr()

    assert _admin(web, "leads", "delete", str(lead.id)) == 1  # not a terminal, no --yes
    assert "add --yes" in capsys.readouterr().out
    assert web.ctx.db.get_lead(lead.id) is not None
    assert _admin(web, "leads", "delete", str(lead.id), stdin=Tty("n\n")) == 1
    assert web.ctx.db.get_lead(lead.id) is not None
    capsys.readouterr()

    before = web.ctx.db.event_counts()
    assert _admin(web, "leads", "delete", str(lead.id), stdin=Tty("y\n")) == 0
    out = capsys.readouterr().out
    assert f"#{lead.id}" in out and "Aisha Khan <aisha@bank.example.com>" in out
    assert f"deleted lead #{lead.id}" in out and "unlinked 1 usage event" in out
    assert web.ctx.db.get_lead(lead.id) is None
    assert [x.name for x in web.ctx.db.list_leads()] == ["Other Person"]
    assert web.ctx.db.event_counts() == before
    assert ("lead_submitted", None) in _event_refs(web)
    assert _admin(web, "leads", "delete", str(lead.id), "--yes") == 1
    assert f"no lead #{lead.id}" in capsys.readouterr().out


def test_new_scan_id_never_starts_with_a_dash(monkeypatch: pytest.MonkeyPatch) -> None:
    # `pqcheckup-admin results delete -abc...` reads the id as an option: no id may start with "-".
    drawn = iter(["-" + "a" * 21, "b" * 22])
    monkeypatch.setattr("pqcheckup.web.jobs.secrets.token_urlsafe", lambda _n: next(drawn))
    assert new_scan_id() == "b" * 22


def test_admin_results_delete_removes_copies_events_and_cache(
    web: Web, capsys: pytest.CaptureFixture[str]
) -> None:
    keep = web.scan_id("keep.example.org")
    scan_id = web.scan_id("gone.example.org")
    reused = web.scan_id("gone.example.org")  # 1-hour cache: a copy of the same handshakes
    refiltered = _refilter(web, scan_id)
    web.client.get(f"/r/{scan_id}")
    web.client.get(f"/r/{scan_id}/report.json")
    before = web.ctx.db.event_counts()
    calls = len(web.scanner.endpoint_calls)
    capsys.readouterr()

    assert _admin(web, "results", "delete", scan_id) == 1
    assert web.ctx.db.get_scan(scan_id) is not None
    assert _admin(web, "results", "delete", f"https://pqcheckup.example/r/{scan_id}", "--yes") == 0
    out = capsys.readouterr().out
    assert "gone.example.org:443" in out and "deleted 3 result(s)" in out
    assert web.ctx.db.event_counts() == before  # counts stay, links go
    for gone in (scan_id, reused, refiltered):
        assert web.ctx.db.get_scan(gone) is None
        assert gone in out
        assert all(ref != gone for _, ref in _event_refs(web))
        assert web.client.get(f"/r/{gone}").status_code == 404
    assert web.ctx.db.get_scan(keep) is not None
    web.scan_id("gone.example.org")
    assert len(web.scanner.endpoint_calls) == calls + 1  # nothing left to serve from cache


def test_admin_results_delete_code_result(web: Web, capsys: pytest.CaptureFixture[str]) -> None:
    code_id = str(web.upload(make_zip()).headers["location"]).removeprefix("/c/")
    assert _admin(web, "results", "delete", code_id, stdin=Tty("yes\n")) == 0
    assert "deleted 1 result(s)" in capsys.readouterr().out
    assert web.ctx.db.get_scan(code_id) is None
    assert _admin(web, "results", "delete", code_id, "--yes") == 1
    assert _admin(web, "results", "delete", "../etc/passwd", "--yes") == 1
    assert "no result" in capsys.readouterr().out


# --------------------------------------------------------------------------- 6. logs
def test_logs_never_contain_result_ids(
    make_web: Callable[..., Web], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    web = make_web()
    web.scanner.endpoint_error = RuntimeError("boom")
    failed = web.scan_id("fails.example.org")
    web.scanner.endpoint_error = None
    ok = web.scan_id("works.example.org")
    web.client.get(f"/r/{ok}")
    web.client.get(f"/api/r/{ok}/status")
    web.client.get(f"/r/{ok}/report.json")

    def broken_scan_code(*args: object, **kwargs: object) -> object:
        raise RuntimeError("engine crash")

    web.scanner.scan_code = broken_scan_code  # type: ignore[method-assign]
    code_id = str(web.upload(make_zip()).headers["location"]).removeprefix("/c/")
    assert web.ctx.db.get_scan(code_id).state == "error"  # type: ignore[union-attr]

    # The app's own log lines (the test client's httpx logger prints full URLs; it is not ours).
    text = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("pqcheckup"))
    for scan_id in (failed, ok, code_id):
        assert scan_id not in text
    assert f"endpoint scan of result {log_ref(failed)} failed" in text
    assert f"code scan of result {log_ref(code_id)} failed" in text
    assert re.search(r"GET /r/\{scan_id\} 200 ", text)  # the route template, not the path
    assert re.search(r"GET /api/r/\{scan_id\}/status 200 ", text)
    assert re.fullmatch(r"[0-9a-f]{10}", log_ref(ok))


# --------------------------------------------------------------------------- 9. code evidence
def test_web_code_results_keep_no_matched_source_text(web: Web) -> None:
    location = str(web.upload(make_zip()).headers["location"])
    row = web.ctx.db.get_scan(location.removeprefix("/c/"))
    assert row is not None and row.report_json is not None
    stored = json.loads(row.report_json)
    findings = stored["findings"] + stored["code"]["findings"]
    assert findings and all(f["evidence"] == {} and f["snippet"] is None for f in findings)
    assert CONFIG_VALUE not in row.report_json
    assert stored["code"]["key_material"]  # key metadata (no key bytes) is kept
    for suffix in ("", "/report.json", "/report.html", "/results.sarif", "/cbom.json"):
        assert CONFIG_VALUE not in web.client.get(location + suffix).text, suffix


# --------------------------------------------------------------------------- 8. probe text
def test_probe_descriptions_match_the_scanner() -> None:
    probes = {name: what for name, what, _ in content.PROBES}
    realistic = probes["Realistic browser hello"]
    assert "about 1.4 KB in total" in realistic and "(about 1.2 KB)" in realistic
    assert round(mlkem_share.X25519MLKEM768_CLIENT_SHARE_LEN / 1000, 1) == 1.2
    if mlkem_share.mlkem_available():
        from pqcheckup.net.tlsprobe import REALISTIC_SPEC

        hello, _ = REALISTIC_SPEC.build("example.com")
        assert round(len(hello) / 1000, 1) == 1.4
    assert "a second one" in probes["Certificate chain"]
    assert "only if the first fails" in probes["Certificate chain"]
    assert probes["HTTP/3 check (only if the site offers it)"].endswith(
        "a second one only if the server picks x25519 or refuses the first."
    )
    docs = (ROOT / "docs" / "scanning.md").read_text(encoding="utf-8")
    assert "1.5 KB" not in docs and "about 1.4 KB in total" in docs


# --------------------------------------------------------------------------- 7. report wording
def test_site_report_names_form_options_not_cli_flags(web: Web) -> None:
    scan_id = web.scan_id("wording.example.org")
    for path in (f"/r/{scan_id}", f"/r/{scan_id}/report.html"):
        text = web.client.get(path).text
        assert "Tick “Also check the SSH server” to include it." in text, path
        assert "(the “How long must data sent to this site stay secret?” option)" in text, path
        assert "--ssh" not in text and "--shelf-life" not in text, path
    code = str(web.upload(make_zip()).headers["location"])
    for path in (code, f"{code}/report.html"):
        text = web.client.get(path).text
        assert "--ssh" not in text and "--shelf-life" not in text and "Tick" not in text, path
