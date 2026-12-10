"""The /graph connection-graph web flow: form, submit, result, status, guards."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from tests.web.conftest import Web


def test_graph_form_renders(web: Web) -> None:
    page = web.client.get("/graph")
    assert page.status_code == 200
    assert 'action="/graph"' in page.text
    assert "check every server your page uses" in page.text.lower()


def test_graph_form_is_indexable(web: Web) -> None:
    # Only result pages are noindex: the empty form is the page people should find in search.
    page = web.client.get("/graph")
    assert "noindex" not in page.headers.get("x-robots-tag", "")
    assert 'name="robots"' not in page.text


def test_graph_form_prefills_domain(web: Web) -> None:
    page = web.client.get("/graph?domain=example.com")
    assert 'value="example.com"' in page.text


def test_submit_runs_graph_and_shows_result(web: Web) -> None:
    gid = web.graph_id("example.org")
    page = web.client.get(f"/g/{gid}")
    assert page.status_code == 200
    text = page.text
    # The scanner was asked for the right target, capped at the configured origin count.
    target, _options, max_origins = web.scanner.graph_calls[-1]
    assert target == "example.org:443"
    assert max_origins == web.ctx.settings.max_graph_origins
    # Result shows the weakest link, the third parties, and the not-post-quantum callout.
    assert "Weakest link" in text
    assert "ads.tracker.net" in text and "fonts.googleapis.com" in text
    assert '<span class="pq pq-no">not yet</span>' in text
    assert "do not use post-quantum encryption yet" in text or (
        "does not use post-quantum encryption yet" in text
    )
    assert "third party" in text


def test_status_api_reports_done(web: Web) -> None:
    gid = web.graph_id("example.org")
    data = web.client.get(f"/api/g/{gid}/status").json()
    assert data["state"] == "done"
    assert data["grade"] == "F"  # the weakest link


def test_result_is_noindex_and_not_cached(web: Web) -> None:
    gid = web.graph_id("example.org")
    page = web.client.get(f"/g/{gid}")
    assert page.headers["x-robots-tag"] == "noindex, nofollow"
    assert page.headers["cache-control"] == "no-store"
    assert '<meta name="robots" content="noindex, nofollow">' in page.text


def test_submit_without_csrf_is_403(web: Web) -> None:
    web.client.get("/graph")
    response = web.graph("example.org", csrf=False)
    assert response.status_code == 403
    assert web.scanner.graph_calls == []


def test_invalid_domain_returns_form_error(web: Web) -> None:
    response = web.graph("not a domain!!")
    assert response.status_code == 400
    assert 'action="/graph"' in response.text  # back on the form
    assert web.scanner.graph_calls == []


def test_unknown_result_is_404(web: Web) -> None:
    assert web.client.get("/g/AAAAAAAAAAAAAAAAAAAAAA").status_code == 404
    assert web.client.get("/g/not-valid").status_code == 404


def test_scan_failure_shows_error_state(web: Web) -> None:
    web.scanner.graph_error = RuntimeError("boom")
    gid = web.graph_id("example.org")
    page = web.client.get(f"/g/{gid}")
    assert page.status_code == 200
    assert "could not finish" in page.text.lower()
    assert "boom" not in page.text  # internal detail never leaked
    assert web.client.get(f"/api/g/{gid}/status").json()["state"] == "error"


def test_rate_limited_after_the_hourly_cap(make_web: Callable[..., Web]) -> None:
    web = make_web(rate_scan_hour=1)
    assert web.graph("a.example.org").status_code == 303
    assert web.graph("b.example.org").status_code == 429


def test_graph_can_be_disabled(make_web: Callable[..., Web]) -> None:
    web = make_web(graph_enabled=False)
    assert web.client.get("/graph").status_code == 404
    assert web.graph("example.org").status_code == 404


def test_max_origins_is_honoured(make_web: Callable[..., Web]) -> None:
    web = make_web(max_graph_origins=1)
    gid = web.graph_id("example.org")
    _target, _options, max_origins = web.scanner.graph_calls[-1]
    assert max_origins == 1
    # Only one origin graded, so the fake drops the classical one -> weakest link A.
    assert web.client.get(f"/api/g/{gid}/status").json()["grade"] == "A"


@pytest.mark.parametrize("domain", ["example.org", "sub.example.org"])
def test_requester_hash_cleared_covers_graphs(web: Web, domain: str) -> None:
    gid = web.graph_id(domain)
    row = web.ctx.db.get_graph(gid)
    assert row is not None and row.requester_hash  # stored at creation
    web.ctx.db.clear_requester_hashes_before("2999-01-01T00:00:00Z")
    row2 = web.ctx.db.get_graph(gid)
    assert row2 is not None and row2.requester_hash == ""  # blanked by retention
