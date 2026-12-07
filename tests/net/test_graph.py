"""Tests for the connection-graph scan: assembly, redirect-following, weakest link (no network)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pqcheckup.models import KexStatus, ScanOptions
from pqcheckup.net import graph

PAGE = (
    '<link rel="stylesheet" href="https://fonts.googleapis.com/c.css">'
    '<script src="https://ads.tracker.net/t.js"></script>'
)


def _fake_scan(kex_by_host: dict[str, KexStatus], reachable: set[str] | None = None):
    def scan_endpoints(specs, options):  # type: ignore[no-untyped-def]
        out = []
        for s in specs:
            up = reachable is None or s.host in reachable
            kex = kex_by_host.get(s.host, KexStatus.CLASSICAL_ONLY)
            tls = SimpleNamespace(reachable=up, kex_status=kex if up else KexStatus.UNREACHABLE)
            out.append(SimpleNamespace(host=s.host, port=s.port, tls=tls))
        return out

    return scan_endpoints


def _fake_report(grade_by_key: dict[str, str]):
    def build_report(endpoints, code, options):  # type: ignore[no-untyped-def]
        domain_grades = {
            k: SimpleNamespace(grade=SimpleNamespace(value=v)) for k, v in grade_by_key.items()
        }
        return SimpleNamespace(summary=SimpleNamespace(domain_grades=domain_grades))

    return build_report


def test_assembles_primary_and_third_parties(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        graph,
        "scan_endpoints",
        _fake_scan(
            {
                "example.com": KexStatus.PQ_DEFAULT,
                "fonts.googleapis.com": KexStatus.PQ_DEFAULT,
                "ads.tracker.net": KexStatus.CLASSICAL_ONLY,
            }
        ),
    )
    monkeypatch.setattr(
        graph,
        "build_report",
        _fake_report(
            {
                "example.com:443": "A",
                "fonts.googleapis.com:443": "A",
                "ads.tracker.net:443": "F",
            }
        ),
    )
    g = graph.scan_connection_graph("example.com", ScanOptions(), html_fetcher=lambda h, o: PAGE)

    assert g.primary.host == "example.com"
    assert g.primary.grade == "A" and g.primary.post_quantum is True
    assert g.primary.source == "page" and g.primary.third_party is False
    assert {n.host for n in g.origins} == {"fonts.googleapis.com", "ads.tracker.net"}
    tracker = next(n for n in g.origins if n.host == "ads.tracker.net")
    assert tracker.grade == "F" and tracker.post_quantum is False and tracker.third_party is True
    assert g.weakest_grade == "F"
    assert [n.host for n in g.not_pq] == ["ads.tracker.net"]


def test_unreachable_origin_is_not_counted_against_pq(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        graph,
        "scan_endpoints",
        _fake_scan({"example.com": KexStatus.PQ_DEFAULT}, reachable={"example.com"}),
    )
    monkeypatch.setattr(graph, "build_report", _fake_report({"example.com:443": "A"}))
    g = graph.scan_connection_graph("example.com", ScanOptions(), html_fetcher=lambda h, o: PAGE)

    down = next(n for n in g.origins if n.host == "ads.tracker.net")
    assert down.reachable is False and down.post_quantum is None
    assert down not in g.not_pq
    assert g.weakest_grade == "A"  # only gradeable nodes count


def test_no_html_means_only_the_primary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        graph, "scan_endpoints", _fake_scan({"example.com": KexStatus.PQ_DEFAULT})
    )
    monkeypatch.setattr(graph, "build_report", _fake_report({"example.com:443": "A"}))
    g = graph.scan_connection_graph("example.com", ScanOptions(), html_fetcher=lambda h, o: "")
    assert g.origins == []
    assert g.weakest_grade == "A"


# --------------------------------------------------------------------------- redirect handling
@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("https://www.example.com/", ("www.example.com", "/")),  # apex -> www
        ("/en/", ("example.com", "/en/")),  # relative, same host
        ("https://cdn.example.com/x", ("cdn.example.com", "/x")),  # same registrable domain
        ("https://evil.net/", None),  # third-party host: refused
        ("http://www.example.com/", None),  # downgrade to http: refused
        ("", None),
    ],
)
def test_redirect_target(location: str, expected: tuple[str, str] | None) -> None:
    assert graph._redirect_target("example.com", "/", location) == expected


def test_default_fetch_follows_one_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_fetch(host, path, options, *, max_bytes, accept):  # type: ignore[no-untyped-def]
        calls.append(host)
        if host == "example.com":
            return SimpleNamespace(
                status=301, headers=[("Location", "https://www.example.com/")], body=b""
            )
        return SimpleNamespace(status=200, headers=[], body=b"<html>ok</html>")

    monkeypatch.setattr(graph, "fetch_https", fake_fetch)
    assert graph._default_fetch("example.com", ScanOptions()) == "<html>ok</html>"
    assert calls == ["example.com", "www.example.com"]


def test_default_fetch_stops_at_redirect_to_third_party(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_fetch(host, path, options, *, max_bytes, accept):  # type: ignore[no-untyped-def]
        return SimpleNamespace(
            status=302, headers=[("location", "https://elsewhere.net/")], body=b""
        )

    monkeypatch.setattr(graph, "fetch_https", fake_fetch)
    assert graph._default_fetch("example.com", ScanOptions()) == ""
