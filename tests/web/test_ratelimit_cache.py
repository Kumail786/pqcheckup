"""Per-IP and per-target limits, the 1-hour cache and in-flight dedupe (PLAN §10)."""

from __future__ import annotations

import re
import time
from collections.abc import Callable

from tests.web.conftest import Web

IP_A = {"Fly-Client-IP": "203.0.113.5"}
IP_B = {"Fly-Client-IP": "203.0.113.6"}


def test_eleventh_scan_in_an_hour_is_429(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly", rate_scan_hour=10, rate_scan_day=30)
    for i in range(10):
        assert web.scan(f"site{i}.example.org", headers=IP_A).status_code == 303
    response = web.scan("site10.example.org", headers=IP_A)
    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0
    assert "limit" in response.text
    assert len(web.scanner.endpoint_calls) == 10
    # Another requester is not affected.
    assert web.scan("site10.example.org", headers=IP_B).status_code == 303


def test_daily_ip_limit(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly", rate_scan_hour=100, rate_scan_day=30)
    for i in range(30):
        assert web.scan(f"d{i}.example.org", headers=IP_A).status_code == 303
    assert web.scan("d30.example.org", headers=IP_A).status_code == 429


def test_fly_header_ignored_without_trust_proxy(make_web: Callable[..., Web]) -> None:
    web = make_web(rate_scan_hour=2)
    assert web.scan("a.example.org", headers=IP_A).status_code == 303
    assert web.scan("b.example.org", headers=IP_B).status_code == 303
    # Spoofed header cannot buy new quota: the socket peer is the key.
    assert web.scan("c.example.org", headers={"Fly-Client-IP": "1.1.1.1"}).status_code == 429


def test_31st_fresh_scan_of_a_target_in_a_day_is_429(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly", cache_ttl_s=0, rate_target_day=30)
    for i in range(30):
        ip = {"Fly-Client-IP": f"198.51.100.{i + 1}"}
        assert web.scan("popular.example.org", headers=ip).status_code == 303
    response = web.scan("popular.example.org", headers={"Fly-Client-IP": "198.51.100.200"})
    assert response.status_code == 429
    assert len(web.scanner.endpoint_calls) == 30
    # Other targets are unaffected.
    assert web.scan("other.example.org", headers=IP_A).status_code == 303


def test_repeat_within_an_hour_reuses_result_without_scanning(web: Web) -> None:
    first = web.scan_id("cached.example.org")
    assert len(web.scanner.endpoint_calls) == 1
    second = web.scan_id("cached.example.org", situation=["pci"])
    assert second != first
    assert len(web.scanner.endpoint_calls) == 1  # spy: no second network scan
    assert web.scanner.report_calls[-1].frameworks == ("pci",)  # rebuilt with new options
    page = web.client.get(f"/r/{second}").text
    assert 'class="grade-badge grade-b"' in page
    assert "Shown for: PCI DSS." in page
    row = web.ctx.db.get_scan(second)
    original = web.ctx.db.get_scan(first)
    assert row is not None and original is not None
    assert row.raw_json == original.raw_json
    assert row.state == "done"


def test_cache_is_keyed_by_ssh_and_port(web: Web) -> None:
    web.scan_id("k.example.org")
    web.scan_id("k.example.org", port="8443")
    web.scan_id("k.example.org", ssh="on", ssh_authorized="on")
    assert len(web.scanner.endpoint_calls) == 3


def test_cache_expires_after_ttl(web: Web) -> None:
    web.scan_id("ttl.example.org")
    later = time.time() + 3601
    web.ctx.jobs.clock = lambda: later
    web.scan_id("ttl.example.org")
    assert len(web.scanner.endpoint_calls) == 2


def test_cache_hits_do_not_count_against_target_limit(make_web: Callable[..., Web]) -> None:
    web = make_web(rate_target_day=1)
    for _ in range(5):
        assert web.scan("hot.example.org").status_code == 303
    assert len(web.scanner.endpoint_calls) == 1


def test_rate_keys_are_hmac_hashes_not_ips(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly")
    scan_id = web.scan_id("hash.example.org", headers=IP_A)
    with web.ctx.db.connect() as conn:
        keys = [
            row[0]
            for row in conn.execute("SELECT key FROM rate_events WHERE bucket LIKE 'scan_ip%'")
        ]
        dump = "\n".join(str(tuple(r)) for r in conn.execute("SELECT * FROM scans"))
    assert keys and all(re.fullmatch(r"[0-9a-f]{32}", k) for k in keys)
    assert "203.0.113.5" not in dump
    row = web.ctx.db.get_scan(scan_id)
    assert row is not None and re.fullmatch(r"[0-9a-f]{32}", row.requester_hash)


def test_upload_rate_limit(make_web: Callable[..., Web]) -> None:
    from tests.web.conftest import make_zip

    web = make_web(rate_upload_hour=5)
    for _ in range(5):
        assert web.upload(make_zip()).status_code == 303
    response = web.upload(make_zip())
    assert response.status_code == 429
    assert web.upload_dirs() == []
