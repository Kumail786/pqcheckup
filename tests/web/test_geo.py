"""Country counting: the GeoIP resolver, the aggregate tally, and the request hook.

These tests use the bundled DB-IP database (no network) and the real middleware. The request
path trusts ``Fly-Client-IP`` under ``trust_proxy="fly"``, which lets a test name the visitor's
IP without spoofing a socket peer.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from pqcheckup.web.db import Database
from pqcheckup.web.geo import load_resolver
from tests.web.conftest import Web


# --------------------------------------------------------------------------- resolver
def test_resolver_maps_known_ips() -> None:
    resolver = load_resolver()
    assert resolver is not None
    assert resolver.country("8.8.8.8") == "US"
    assert resolver.country("203.82.48.1") == "PK"


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "::1", "not-an-ip", ""])
def test_resolver_returns_none_for_private_or_junk(ip: str) -> None:
    resolver = load_resolver()
    assert resolver is not None
    assert resolver.country(ip) is None


def test_load_resolver_missing_file_returns_none(tmp_path: Path) -> None:
    assert load_resolver(tmp_path / "does-not-exist.mmdb.gz") is None


# --------------------------------------------------------------------------- db tally
def test_bump_country_accumulates(tmp_path: Path) -> None:
    db = Database(str(tmp_path / "t.db"))
    db.migrate()
    db.bump_country("PK", at="2026-12-08T00:00:00Z")
    db.bump_country("PK", at="2026-12-08T01:00:00Z")
    db.bump_country("US", at="2026-12-08T02:00:00Z")
    by_code = {h.country: h for h in db.country_hits()}
    assert by_code["PK"].hits == 2
    assert by_code["US"].hits == 1
    assert by_code["PK"].first_seen == "2026-12-08T00:00:00Z"  # unchanged on later bumps
    assert by_code["PK"].last_seen == "2026-12-08T01:00:00Z"
    # most hits first
    assert [h.country for h in db.country_hits()] == ["PK", "US"]


# --------------------------------------------------------------------------- request hook
@pytest.fixture
def geo_web(make_web: Callable[..., Web]) -> Web:
    return make_web(geo_enabled=True, trust_proxy="fly")


def _counts(web: Web) -> dict[str, int]:
    return {h.country: h.hits for h in web.ctx.db.country_hits()}


def test_page_view_counts_the_visitor_country(geo_web: Web) -> None:
    geo_web.client.get("/", headers={"fly-client-ip": "8.8.8.8"})
    assert _counts(geo_web) == {"US": 1}


def test_repeat_views_accumulate(geo_web: Web) -> None:
    for _ in range(3):
        geo_web.client.get("/", headers={"fly-client-ip": "203.82.48.1"})
    geo_web.client.get("/about", headers={"fly-client-ip": "8.8.8.8"})
    assert _counts(geo_web) == {"PK": 3, "US": 1}


@pytest.mark.parametrize("path", ["/static/app.css", "/healthz", "/robots.txt", "/sitemap.xml"])
def test_assets_health_and_robots_are_not_counted(geo_web: Web, path: str) -> None:
    geo_web.client.get(path, headers={"fly-client-ip": "8.8.8.8"})
    assert _counts(geo_web) == {}


def test_private_ip_is_not_counted(geo_web: Web) -> None:
    geo_web.client.get("/", headers={"fly-client-ip": "10.0.0.5"})
    assert _counts(geo_web) == {}


def test_disabled_by_default_in_fixture(web: Web) -> None:
    # The base fixture ships geo_enabled=False, so nothing is counted.
    web.client.get("/", headers={"fly-client-ip": "8.8.8.8"})
    assert _counts(web) == {}
