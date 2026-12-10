"""Endpoint scan flow: submit -> 303 -> result page, status API, downloads, jobs."""

from __future__ import annotations

import json
import time
from collections.abc import Callable

import pytest

from pqcheckup.constants import VERSION
from pqcheckup.errors import BlockedAddress
from pqcheckup.models import IpPolicy
from pqcheckup.web.db import iso_at
from pqcheckup.web.jobs import MSG_INTERNAL, _ThrottledProgress
from tests.web.conftest import Web, make_zip


def test_valid_scan_redirects_to_done_page_with_grade(web: Web) -> None:
    response = web.scan("Example.ORG")
    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/r/") and len(location) == 3 + 22
    page = web.client.get(location)
    assert page.status_code == 200
    text = page.text
    assert 'class="grade-badge grade-b"' in text
    assert 'aria-label="Post-quantum readiness grade B"' in text
    # A plain verdict leads; the report's technical headline stays as a summary line.
    assert "example.org is almost ready for quantum computers." in text
    assert "Fake headline for example.org." in text
    assert "Fake reason for example.org." in text
    # Top fix, deadlines with context, share box, audit CTA, downloads, report fragment.
    assert "Fix this first" in text and "Turn on hybrid post-quantum key exchange in nginx" in text
    assert "Verified against official documentation (reviewed 6 Dec 2026)" in text
    assert "SAMA: cryptographic inventory procedures" in text
    assert "31 Dec 2026, 25 days left" in text and "reported" in text
    assert f'value="http://localhost:8080{location}"' in text
    assert 'data-copy-target="share-url"' in text
    assert f'href="/audit?scan={location[3:]}"' in text and "Get a full audit" in text
    for suffix in ("report.html", "report.json", "cbom.json"):
        assert f'href="{location}/{suffix}"' in text
    assert 'id="summary"' in text  # the report fragment is embedded


def test_scanner_receives_safe_web_options(web: Web) -> None:
    web.scan_id("example.org", situation=["sama", "eu"], shelf_life="5-10")
    spec, options = web.scanner.endpoint_calls[0]
    assert (spec.host, spec.port) == ("example.org", 443)
    assert options.ip_policy == IpPolicy.PUBLIC_ONLY
    assert options.include_snippets is False
    assert options.ssh is False
    assert options.tls_port == 443
    assert options.frameworks == ("sama", "dora", "eu")
    assert options.shelf_life_years == 7.5
    assert options.user_agent == (
        f"pqcheckup/{VERSION} (post-quantum readiness check; +http://localhost:8080/about)"
    )


def test_no_situation_means_all_frameworks(web: Web) -> None:
    scan_id = web.scan_id()
    assert web.scanner.endpoint_calls[0][1].frameworks == ("all",)
    assert (
        "Showing deadlines from every framework we track that relate to this result."
        in web.client.get(f"/r/{scan_id}").text
    )


def test_port_8443_and_url_input(web: Web) -> None:
    web.scan_id("https://Shop.Example.org:8443/checkout?x=1")
    spec, options = web.scanner.endpoint_calls[0]
    assert (spec.host, spec.port, options.tls_port) == ("shop.example.org", 8443, 8443)


def test_status_api(web: Web) -> None:
    scan_id = web.scan_id()
    data = web.client.get(f"/api/r/{scan_id}/status").json()
    assert data == {"state": "done", "progress": "", "grade": "B"}


def test_downloads(web: Web) -> None:
    scan_id = web.scan_id()
    report = web.client.get(f"/r/{scan_id}/report.json")
    assert report.status_code == 200
    assert report.headers["content-disposition"] == 'attachment; filename="pqcheckup-report.json"'
    assert json.loads(report.text)["scan_id"] == scan_id
    cbom = web.client.get(f"/r/{scan_id}/cbom.json")
    assert cbom.headers["content-disposition"] == 'attachment; filename="pqcheckup-cbom.json"'
    assert json.loads(cbom.text)["bomFormat"] == "CycloneDX"
    html = web.client.get(f"/r/{scan_id}/report.html")
    assert html.text.lstrip().lower().startswith("<!doctype html")
    events = web.ctx.db.event_counts()
    assert events["download_json"] == 1 and events["download_cbom"] == 1


def test_share_page_has_no_code_findings(web: Web) -> None:
    upload = web.upload(make_zip())
    code_id = upload.headers["location"].removeprefix("/c/")
    scan_id = web.scan_id()
    page = web.client.get(f"/r/{scan_id}").text
    for marker in (
        "KEY-PRIVATE-COMMITTED",
        "deploy/certs/server.key",
        "PY-JWT-RS256",
        "SECRET-SNIPPET",
    ):
        assert marker not in page
    report = json.loads(web.client.get(f"/r/{scan_id}/report.json").text)
    assert report["code"] is None
    # Code results never appear under the share URL, and vice versa.
    assert web.client.get(f"/r/{code_id}").status_code == 404
    assert web.client.get(f"/r/{code_id}/report.json").status_code == 404
    assert web.client.get(f"/c/{scan_id}").status_code == 404


def test_pending_page_polls_and_has_meta_refresh_fallback(web: Web) -> None:
    db = web.ctx.db
    db.create_scan(
        scan_id="P" * 22,
        kind="endpoint",
        target="example.org:443",
        ssh=False,
        options_json="{}",
        requester_hash="x",
        created_at=iso_at(time.time()),
    )
    db.set_progress("P" * 22, "Probing X25519MLKEM768")
    text = web.client.get("/r/" + "P" * 22).text
    assert 'data-status-url="/api/r/PPPPPPPPPPPPPPPPPPPPPP/status"' in text
    assert '<noscript><meta http-equiv="refresh" content="3"></noscript>' in text
    assert "Probing X25519MLKEM768" in text
    status = web.client.get("/api/r/" + "P" * 22 + "/status").json()
    assert status == {"state": "queued", "progress": "Probing X25519MLKEM768", "grade": None}


def test_engine_crash_shows_safe_error(make_web: Callable[..., Web]) -> None:
    web = make_web()
    web.scanner.endpoint_error = RuntimeError("Traceback: internal secret")
    scan_id = web.scan_id()
    text = web.client.get(f"/r/{scan_id}").text
    assert "We could not finish this check" in text
    assert MSG_INTERNAL in text
    assert "internal secret" not in text
    assert web.ctx.db.get_scan(scan_id).state == "error"  # type: ignore[union-attr]


def test_engine_blocked_address_shows_private_message(web: Web) -> None:
    web.scanner.endpoint_error = BlockedAddress("example.org", "10.0.0.1", "private")
    scan_id = web.scan_id()
    assert "private or reserved address" in web.client.get(f"/r/{scan_id}").text


def test_hard_budget_stops_slow_scans(make_web: Callable[..., Web]) -> None:
    web = make_web(endpoint_hard_budget_s=0.2)
    web.scanner.delay_s = 1.5
    scan_id = web.scan_id()
    row = web.ctx.db.get_scan(scan_id)
    assert row is not None and row.state == "error"
    assert "took longer than" in (row.error or "")


@pytest.mark.parametrize(
    "bad", ["short", "AAAAAAAAAAAAAAAAAAAAAAA", "../../etc/passwd", "a" * 21 + "!"]
)
def test_bad_ids_are_404(web: Web, bad: str) -> None:
    assert web.client.get(f"/r/{bad}").status_code == 404
    assert web.client.get(f"/api/r/{bad}/status").status_code == 404


def test_api_errors_are_json(web: Web) -> None:
    response = web.client.get("/api/r/" + "Z" * 22 + "/status")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert "error" in response.json()


def test_ssh_requires_authorization(web: Web) -> None:
    response = web.scan("example.org", ssh="on")
    assert response.status_code == 400
    assert "authorized to test it" in response.text
    assert web.scanner.endpoint_calls == []
    ok = web.scan("example.org", ssh="on", ssh_authorized="on")
    assert ok.status_code == 303
    assert web.scanner.endpoint_calls[0][1].ssh is True
    assert "SSH included" in web.client.get(ok.headers["location"]).text


def test_situation_selector_rebuilds_without_rescanning(web: Web) -> None:
    scan_id = web.scan_id()
    assert len(web.scanner.endpoint_calls) == 1
    response = web.post(f"/r/{scan_id}/situation", {"situation": ["sama", "pci"]})
    assert response.status_code == 303
    new_id = response.headers["location"].removeprefix("/r/")
    assert new_id != scan_id
    assert len(web.scanner.endpoint_calls) == 1  # no network
    assert web.scanner.report_calls[-1].frameworks == ("sama", "pci")
    assert "Shown for: SAMA, PCI DSS." in web.client.get(f"/r/{new_id}").text


def test_busy_queue_returns_503(make_web: Callable[..., Web]) -> None:
    web = make_web(max_queue=1)
    web.ctx.db.create_scan(
        scan_id="Q" * 22,
        kind="endpoint",
        target="other.example.org:443",
        ssh=False,
        options_json="{}",
        requester_hash="x",
        created_at=iso_at(time.time()),
    )
    response = web.scan("example.org")
    assert response.status_code == 503
    assert response.headers["retry-after"] == "60"
    assert web.scanner.endpoint_calls == []


def test_inflight_scan_is_reused(web: Web) -> None:
    web.ctx.db.create_scan(
        scan_id="R" * 22,
        kind="endpoint",
        target="example.org:443",
        ssh=False,
        options_json="{}",
        requester_hash="x",
        created_at=iso_at(time.time()),
        state="running",
    )
    response = web.scan("example.org")
    assert response.headers["location"] == "/r/" + "R" * 22
    assert web.scanner.endpoint_calls == []


def test_threaded_jobs_complete(make_web: Callable[..., Web]) -> None:
    web = make_web(sync_jobs=False, workers=2)
    scan_id = web.scan_id()
    deadline = time.monotonic() + 10
    state = ""
    while time.monotonic() < deadline:
        state = web.client.get(f"/api/r/{scan_id}/status").json()["state"]
        if state == "done":
            break
        time.sleep(0.05)
    assert state == "done"
    assert web.client.get("/healthz").json()["workers"] == 2


def test_startup_marks_interrupted_scans(make_web: Callable[..., Web]) -> None:
    first = make_web()
    for state, sid in (("queued", "S" * 22), ("running", "T" * 22)):
        first.ctx.db.create_scan(
            scan_id=sid,
            kind="endpoint",
            target="example.org:443",
            ssh=False,
            options_json="{}",
            requester_hash="x",
            created_at=iso_at(time.time()),
            state=state,
        )
    second = make_web()  # same DB file; its lifespan runs startup recovery
    for sid in ("S" * 22, "T" * 22):
        row = second.ctx.db.get_scan(sid)
        assert row is not None and row.state == "error"
        assert row.error == "interrupted, please rescan"


def test_progress_writes_are_throttled(web: Web) -> None:
    db = web.ctx.db
    db.create_scan(
        scan_id="U" * 22,
        kind="endpoint",
        target="example.org:443",
        ssh=False,
        options_json="{}",
        requester_hash="x",
        created_at=iso_at(time.time()),
    )
    now = [100.0]
    writes: list[str] = []
    original = db.set_progress

    def spy(scan_id: str, text: str) -> None:
        writes.append(text)
        original(scan_id, text)

    db.set_progress = spy  # type: ignore[method-assign]
    progress = _ThrottledProgress(db, "U" * 22, lambda: now[0], 1.0)
    for t, msg in ((100.0, "a"), (100.4, "b"), (100.9, "c"), (101.1, "d"), (101.5, "e")):
        now[0] = t
        progress(msg)
    progress.close()
    progress("after close")
    assert writes == ["a", "d"]


def test_result_views_counted_creator_vs_other(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly")
    scan_id = web.scan_id(headers={"Fly-Client-IP": "198.51.100.1"})
    web.client.get(f"/r/{scan_id}", headers={"Fly-Client-IP": "198.51.100.1"})
    web.client.get(f"/r/{scan_id}", headers={"Fly-Client-IP": "198.51.100.2"})
    counts = web.ctx.db.event_counts()
    assert counts["result_view_creator"] == 1
    assert counts["result_view_other"] == 1
