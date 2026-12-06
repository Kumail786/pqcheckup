"""Regression tests for the security review of the web layer (one section per finding)."""

from __future__ import annotations

import ipaddress
import json
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

from pqcheckup.errors import BlockedAddress
from pqcheckup.models import IpPolicy, ScanOptions
from pqcheckup.web import admin
from pqcheckup.web.isolation import run_isolated
from pqcheckup.web.jobs import MSG_CODE_MEMORY, MSG_CODE_TIMEOUT, MSG_INTERNAL
from pqcheckup.web.security import ip_hash, ip_key, strip_controls
from pqcheckup.web.validation import _EXTRA_BLOCKED, _fallback_reason, _fallback_resolve
from tests.web.conftest import FakeDns, FakeScanner, Web, make_zip


# --------------------------------------------------------------------------- 1. code-job limits
@dataclass
class SlowScanner(FakeScanner):
    """Picklable scanner for the child process: sleeps or allocates inside ``scan_code``."""

    code_sleep_s: float = 0.0
    code_alloc_mb: int = 0

    def scan_code(self, source, options, progress):  # type: ignore[no-untyped-def]
        if progress is not None:
            progress("Reading files")
        if self.code_sleep_s:
            time.sleep(self.code_sleep_s)
        if self.code_alloc_mb:
            hog = bytearray(self.code_alloc_mb * 2**20)
            hog[-1] = 1
        return super().scan_code(source, options, progress)


def _wait_state(web: Web, location: str, timeout: float = 60.0) -> dict[str, object]:
    deadline = time.monotonic() + timeout
    status: dict[str, object] = {}
    while time.monotonic() < deadline:
        status = web.client.get(f"/api{location}/status").json()
        if status["state"] in ("done", "error"):
            return status
        time.sleep(0.1)
    raise AssertionError(f"job did not finish: {status}")


def _isolated_web(make_web: Callable[..., Web], scanner: FakeScanner, **overrides: object) -> Web:
    web = make_web(sync_jobs=False, workers=2, **overrides)
    web.ctx.jobs.scanner = scanner  # the child gets a pickled copy
    return web


def test_slow_code_scan_is_killed_and_server_stays_responsive(
    make_web: Callable[..., Web],
) -> None:
    web = _isolated_web(make_web, SlowScanner(code_sleep_s=60), code_hard_limit_s=3.0)
    started = time.monotonic()
    response = web.upload(make_zip())
    assert response.status_code == 303
    location = response.headers["location"]
    worst = 0.0
    while time.monotonic() - started < 2.0:  # the child is busy; the server must not be
        t0 = time.monotonic()
        assert web.client.get("/healthz").status_code == 200
        worst = max(worst, time.monotonic() - t0)
        time.sleep(0.05)
    status = _wait_state(web, location)
    elapsed = time.monotonic() - started
    assert status["state"] == "error"
    assert worst < 0.5, f"/healthz took {worst:.2f} s while a code job ran"
    assert elapsed < 15, f"the 3 s limit took {elapsed:.1f} s to fire"
    page = web.client.get(location).text
    assert "This upload took too long to check" in page
    assert web.ctx.db.get_scan(location[3:]).error == MSG_CODE_TIMEOUT  # type: ignore[union-attr]
    assert web.upload_dirs() == []
    assert web.ctx.jobs._active_uploads == set()


def test_code_scan_runs_in_child_and_returns_clean_report(make_web: Callable[..., Web]) -> None:
    scanner = SlowScanner()
    web = _isolated_web(make_web, scanner)
    location = web.upload(make_zip({"app/a.py": b"import rsa\n"})).headers["location"]
    status = _wait_state(web, location)
    assert status == {"state": "done", "progress": status["progress"], "grade": "F"}
    row = web.ctx.db.get_scan(location[3:])
    assert row is not None and row.report_json is not None
    assert "SECRET-SNIPPET" not in row.report_json
    report = json.loads(row.report_json)
    assert report["code"]["root_label"] == "project.zip"
    assert scanner.code_calls == []  # it ran in the child, on a pickled copy
    assert web.upload_dirs() == []


def test_archive_rejected_in_child(make_web: Callable[..., Web]) -> None:
    web = _isolated_web(make_web, SlowScanner())
    bomb = make_zip({"zeros.bin": b"\0" * (4 * 2**20)})
    location = web.upload(bomb).headers["location"]
    assert _wait_state(web, location)["state"] == "error"
    assert "Archive rejected" in web.client.get(location).text
    assert web.upload_dirs() == []


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RLIMIT_AS is Linux-only")
def test_memory_hungry_code_scan_is_stopped(make_web: Callable[..., Web]) -> None:
    web = _isolated_web(make_web, SlowScanner(code_alloc_mb=2048), code_memory_mb=384)
    location = web.upload(make_zip()).headers["location"]
    assert _wait_state(web, location)["state"] == "error"
    assert web.ctx.db.get_scan(location[3:]).error == MSG_CODE_MEMORY  # type: ignore[union-attr]
    assert web.upload_dirs() == []


def test_isolated_run_honours_cancel(tmp_path: Path) -> None:
    zip_path = tmp_path / "u.zip"
    zip_path.write_bytes(make_zip())
    cancel = threading.Event()
    threading.Timer(1.0, cancel.set).start()
    t0 = time.monotonic()
    outcome = run_isolated(
        SlowScanner(code_sleep_s=60),
        zip_path,
        "u.zip",
        ScanOptions(include_snippets=False),
        "X" * 22,
        time_limit_s=60,
        memory_bytes=0,
        cancel=cancel,
    )
    assert outcome.kind == "interrupted"
    assert time.monotonic() - t0 < 10


# --------------------------------------------------------------------------- 2. IPv6 /64 keys
def test_ip_key_groups_ipv6_by_64_and_unmaps_ipv4() -> None:
    assert ip_key("203.0.113.5") == "203.0.113.5"
    assert ip_key("::ffff:203.0.113.5") == "203.0.113.5"
    assert ip_key("2001:db8:1:2::1") == ip_key("2001:db8:1:2:ffff:ffff:ffff:ffff")
    assert ip_key("2001:db8:1:2::1") != ip_key("2001:db8:1:3::1")
    assert ip_key("[2001:db8:1:2::1]") == "2001:db8:1:2::/64"
    assert ip_key("testclient") == "testclient"


def test_ipv6_clients_share_a_64_rate_limit(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly", rate_scan_hour=2)

    def scan(ip: str, domain: str) -> int:
        return int(web.scan(domain, headers={"Fly-Client-IP": ip}).status_code)

    assert scan("2001:db8:aa:bb::1", "a.example.org") == 303
    assert scan("2001:db8:aa:bb:1234:5678:9abc:def0", "b.example.org") == 303
    assert scan("2001:db8:aa:bb::ffff", "c.example.org") == 429  # same /64, new address
    assert scan("2001:db8:aa:cc::1", "c.example.org") == 303  # another /64


def test_ipv4_mapped_counts_as_ipv4(make_web: Callable[..., Web]) -> None:
    web = make_web(trust_proxy="fly", rate_scan_hour=1)
    s = web.ctx.settings
    assert ip_hash(s, "::ffff:198.51.100.9") == ip_hash(s, "198.51.100.9")
    headers = {"Fly-Client-IP": "198.51.100.9"}
    assert web.scan("a.example.org", headers=headers).status_code == 303
    mapped = {"Fly-Client-IP": "::ffff:198.51.100.9"}
    assert web.scan("b.example.org", headers=mapped).status_code == 429


# ----------------------------------------------------------------- 3. IP check after NFKC/IDNA
FULLWIDTH_TARGETS = [
    "127.\uff10\uff58\uff11",  # 127.0x1
    # 169.254.0xa9fe
    "169.254.\uff10\uff58\uff41\uff19\uff46\uff45",
    "\uff11\uff12\uff17.\uff10.\uff10.\uff11",  # 127.0.0.1
    "127\u30020\u30020\u30021",  # ideographic full stops
    "127\uff0e1",  # full-width full stop
    "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54",  # localhost
    "metadata.\uff49\uff4e\uff54\uff45\uff52\uff4e\uff41\uff4c",  # metadata.internal
    "example.com\uff1a25",  # full-width colon: port 25
    "\u00a0example.com\u3000x",  # NFKC spaces
]


@pytest.mark.parametrize("domain", FULLWIDTH_TARGETS)
def test_fullwidth_ip_and_reserved_forms_are_400(web: Web, domain: str) -> None:
    response = web.post("/scan", {"domain": domain, "port": "443"})
    assert response.status_code == 400, domain
    assert web.scanner.endpoint_calls == []


def test_fullwidth_domain_still_works(web: Web) -> None:
    web.scan_id("\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.org")  # example.org
    assert web.scanner.endpoint_calls[0][0].host == "example.org"


# --------------------------------------------------------------------------- 4. fec0::/10
def test_site_local_ipv6_is_blocked_by_fallback(fake_dns: FakeDns) -> None:
    assert ipaddress.ip_network("fec0::/10") in _EXTRA_BLOCKED
    assert _fallback_reason(ipaddress.ip_address("fec0::1")) is not None
    assert _fallback_reason(ipaddress.ip_address("feff::1")) is not None
    fake_dns.answers["sitelocal.example.org"] = ["fec0::5"]
    with pytest.raises(BlockedAddress):
        _fallback_resolve("sitelocal.example.org", 443, IpPolicy.PUBLIC_ONLY, 2.0)


def test_site_local_answer_rejected_at_submit(web: Web, fake_dns: FakeDns) -> None:
    fake_dns.answers["sitelocal.example.org"] = ["fec0::5"]
    assert web.scan("sitelocal.example.org").status_code == 400
    assert web.scanner.endpoint_calls == []


# --------------------------------------------------------------------------- 5. upload leaks
def test_failing_event_write_does_not_strand_jobs(
    web: Web, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(web.ctx.db, "add_event", broken)
    code = web.upload(make_zip())
    assert code.status_code == 303
    assert _wait_state(web, code.headers["location"])["state"] == "done"
    endpoint_id = web.scan_id()
    assert web.ctx.db.get_scan(endpoint_id).state == "done"  # type: ignore[union-attr]
    assert web.upload_dirs() == []


def test_unexpected_dispatch_error_cleans_up(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    jobs = web.ctx.jobs

    def boom(*_: object) -> None:
        raise ValueError("unexpected")

    monkeypatch.setattr(jobs, "_dispatch", boom)
    response = web.upload(make_zip())
    assert response.status_code == 500
    assert web.upload_dirs() == []
    assert jobs._active_uploads == set()
    with web.ctx.db.connect() as conn:
        states = [r[0] for r in conn.execute("SELECT state FROM scans WHERE kind = 'code'")]
    assert states == ["error"]


def test_base_exception_in_submit_code_cleans_up(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    class Stop(BaseException):
        pass

    def stop(*_: object) -> None:
        raise Stop

    jobs = web.ctx.jobs
    monkeypatch.setattr(jobs, "_dispatch", stop)
    upload_dir = jobs.new_upload_dir()
    zip_path = upload_dir / "upload.zip"
    zip_path.write_bytes(make_zip())
    with pytest.raises(Stop):
        jobs.submit_code(upload_dir, zip_path, label="x.zip", requester_hash="h")
    assert not upload_dir.exists()
    assert jobs._active_uploads == set()
    with web.ctx.db.connect() as conn:
        rows = list(conn.execute("SELECT state, error FROM scans WHERE kind = 'code'"))
    assert [tuple(r) for r in rows] == [("error", MSG_INTERNAL)]


def test_queue_failure_before_row_creation_cleans_up(
    web: Web, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object, **__: object) -> None:
        raise OSError("database is locked")

    monkeypatch.setattr(web.ctx.db, "create_scan", broken)
    assert web.upload(make_zip()).status_code == 500
    assert web.upload_dirs() == []
    assert web.ctx.jobs._active_uploads == set()


# --------------------------------------------------------------------------- 6. control characters
NASTY_NAME = "Ali\x1b[2J\x07ce\u202e\x9b31m"
NASTY_MESSAGE = "line one\r\nline two\x1b]0;owned\x07\tend\x00"


def test_strip_controls() -> None:
    assert strip_controls("a\x1bb\x9bc\u202ed") == "a b c d"
    assert strip_controls("x\r\ny\tz\x00", keep_newlines=True) == "x\ny z "
    assert strip_controls("\x1b", replacement="?") == "?"


def test_lead_form_strips_control_characters(web: Web) -> None:
    response = web.post(
        "/audit",
        {
            "name": NASTY_NAME,
            "email": "ali@example.org",
            "company": "Acme\x1b[31m",
            "domains": "a.example\x07.org",
            "message": NASTY_MESSAGE,
            "consent": "on",
        },
    )
    assert response.status_code == 303
    lead = web.ctx.db.list_leads()[0]
    for value in (lead.name, lead.company, lead.domains, lead.message):
        assert not any(ord(c) < 0x20 and c != "\n" for c in value), repr(value)
        assert not any(0x7F <= ord(c) <= 0x9F for c in value), repr(value)
        assert "\u202e" not in value
    assert lead.name == "Ali [2J ce 31m"
    assert lead.message.splitlines() == ["line one", "line two ]0;owned  end"]


def test_admin_output_sanitises_old_rows(web: Web, capsys: pytest.CaptureFixture[str]) -> None:
    web.ctx.db.add_lead(  # written directly, as if stored before the form fix
        created_at="2026-12-06T00:00:00Z",
        consent=True,
        name=NASTY_NAME,
        email="x@example.org\x1b[0m",
        company="=cmd\x1b|' /C calc'!A0",
        country="",
        role="",
        domains="",
        frameworks="",
        budget="",
        message=NASTY_MESSAGE,
        scan_id="",
    )
    db_path = web.ctx.settings.db_path
    assert admin.main(["--db", db_path, "leads", "list"]) == 0
    listed = capsys.readouterr().out
    assert admin.main(["--db", db_path, "leads", "export", "--csv"]) == 0
    exported = capsys.readouterr().out
    for out in (listed, exported):
        assert "\x1b" not in out and "\x07" not in out and "\x9b" not in out
        assert "\u202e" not in out and "\x00" not in out
    assert "Ali?[2J?ce??31m" in listed
    assert "'=cmd|' /C calc'!A0" in exported
