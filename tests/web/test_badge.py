"""The embeddable SVG grade badge and its result-page snippet."""

from __future__ import annotations

from pqcheckup.web.badge import grade_badge_svg
from tests.web.conftest import Web


def test_badge_svg_shows_grade_and_colour() -> None:
    svg = grade_badge_svg("A")
    assert svg.startswith("<svg") and svg.rstrip().endswith("</svg>")
    assert "post-quantum" in svg
    assert ">A</text>" in svg
    assert "#1f7a4d" in svg  # grade-A green, matching app.css
    assert 'aria-label="post-quantum: A"' in svg


def test_badge_svg_unknown_grade_is_question_mark() -> None:
    for value in (None, "", "Z", "?"):
        svg = grade_badge_svg(value)
        assert ">?</text>" in svg
        assert "#5b6170" in svg  # unknown grey
        assert "A</text>" not in svg


def test_badge_endpoint_serves_svg_with_noindex(web: Web) -> None:
    scan_id = web.scan_id()
    resp = web.client.get(f"/r/{scan_id}/badge.svg")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("image/svg+xml")
    assert resp.headers["x-robots-tag"] == "noindex, nofollow"
    assert "<svg" in resp.text and "post-quantum" in resp.text


def test_badge_endpoint_unknown_scan_is_404(web: Web) -> None:
    assert web.client.get("/r/doesnotexist0000000000/badge.svg").status_code == 404


def test_result_page_has_embed_snippets(web: Web) -> None:
    scan_id = web.scan_id()
    text = web.client.get(f"/r/{scan_id}").text
    assert "Add a badge" in text
    assert f"/r/{scan_id}/badge.svg" in text
    assert "[![Post-quantum readiness]" in text  # markdown snippet
    assert 'id="badge-html"' in text  # html snippet
