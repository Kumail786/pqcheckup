"""Code uploads: size limits, zip checks, temp-dir cleanup, private results, no snippets."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from pqcheckup.code import sources as code_sources
from pqcheckup.errors import ArchiveRejected
from pqcheckup.web.routes_code import safe_label
from tests.web.conftest import Web, make_zip

MiB = 1024 * 1024


def test_valid_zip_gives_private_code_result(web: Web) -> None:
    response = web.upload(make_zip({"app/a.py": b"import rsa\n", "README.md": b"hi"}))
    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/c/")
    page = web.client.get(location)
    assert page.status_code == 200
    text = page.text
    assert 'class="grade-badge grade-f"' in text
    assert "Private result" in text and "deleted 24 hours after the check" in text
    assert "Share this result" not in text and "share-url" not in text
    assert page.headers["x-robots-tag"] == "noindex, nofollow"
    for suffix in ("report.html", "results.sarif", "cbom.json", "report.json"):
        assert f'href="{location}/{suffix}"' in text
    label, names, options = web.scanner.code_calls[0]
    assert label == "project.zip"
    assert sorted(names) == ["README.md", "app/a.py"]
    assert options.include_snippets is False
    assert options.code_deadline_s == 120


def test_no_snippets_stored_or_served(web: Web) -> None:
    location = web.upload(make_zip()).headers["location"]
    scan_id = location.removeprefix("/c/")
    row = web.ctx.db.get_scan(scan_id)
    assert row is not None and row.report_json is not None
    assert "SECRET-SNIPPET" not in row.report_json
    report = json.loads(row.report_json)
    assert report["code"]["findings"] and all(
        f["snippet"] is None for f in report["code"]["findings"]
    )
    assert all(f["snippet"] is None for f in report["findings"])
    for suffix in ("", "/report.json", "/report.html", "/results.sarif"):
        assert "SECRET-SNIPPET" not in web.client.get(location + suffix).text


def test_upload_temp_dir_is_empty_after_job(web: Web) -> None:
    web.upload(make_zip())
    assert web.upload_dirs() == []
    tmp = Path(web.ctx.settings.tmp_dir)
    assert tmp.is_dir()
    assert not any(p.name.startswith("pqcheckup-up-") for p in tmp.iterdir())


def test_21mb_upload_is_413(web: Web) -> None:
    response = web.upload(b"PK\x03\x04" + b"\0" * (21 * MiB))
    assert response.status_code == 413
    assert web.scanner.code_calls == []
    assert web.upload_dirs() == []


def test_upload_just_over_20mb_hits_copy_limit(web: Web) -> None:
    response = web.upload(b"PK\x03\x04" + b"\0" * (20 * MiB + 512 * 1024))
    assert response.status_code == 413
    assert "larger than the upload limit" in response.text
    assert web.upload_dirs() == []


@pytest.mark.parametrize(
    ("filename", "content", "message"),
    [
        ("notes.txt", make_zip(), "Only .zip files"),
        ("project.zip", b"%PDF-1.7 not a zip", "not a zip archive"),
        ("project.zip", b"", "not a zip archive"),
        ("", make_zip(), "Choose a .zip file"),
    ],
)
def test_non_zip_is_400(web: Web, filename: str, content: bytes, message: str) -> None:
    response = web.upload(content, filename=filename)
    assert response.status_code == 400
    assert message in response.text
    assert web.scanner.code_calls == []
    assert web.upload_dirs() == []


def test_archive_rejected_shows_error_page(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    def reject(path: object, **_: object) -> object:
        assert Path(str(path)).is_file()
        raise ArchiveRejected("compression ratio over 100")

    monkeypatch.setattr(code_sources, "open_zip", reject)
    location = web.upload(make_zip()).headers["location"]
    text = web.client.get(location).text
    assert "We could not finish this check" in text
    assert "Archive rejected: compression ratio over 100" in text
    assert web.upload_dirs() == []


def test_crash_during_code_scan_still_cleans_up(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*_: object, **__: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(web.scanner, "scan_code", explode)
    location = web.upload(make_zip()).headers["location"]
    assert "We could not finish this check" in web.client.get(location).text
    assert "boom" not in web.client.get(location).text
    assert web.upload_dirs() == []


def test_label_is_sanitised(web: Web) -> None:
    web.upload(make_zip(), filename="../../my evil<script>.zip")
    assert web.scanner.code_calls[0][0] == "my_evil_script_.zip"


@pytest.mark.parametrize(
    ("name", "label"),
    [
        ("project.zip", "project.zip"),
        ("C:\\Users\\me\\repo.ZIP", "repo.ZIP"),
        ("../../etc/passwd.zip", "passwd.zip"),
        (".hidden.zip", "hidden.zip"),
        ("a b c.zip", "a_b_c.zip"),
        (".zip", "upload.zip"),
        ("x" * 200 + ".zip", "x" * 60 + ".zip"),
    ],
)
def test_safe_label(name: str, label: str) -> None:
    assert safe_label(name) == label


def test_code_result_status_api(web: Web) -> None:
    scan_id = web.upload(make_zip()).headers["location"].removeprefix("/c/")
    assert web.client.get(f"/api/c/{scan_id}/status").json()["state"] == "done"


def test_code_results_expire_after_24_hours(web: Web) -> None:
    scan_id = web.upload(make_zip()).headers["location"].removeprefix("/c/")
    endpoint_id = web.scan_id()
    later = time.time() + 25 * 3600
    web.ctx.jobs.clock = lambda: later
    counts = web.ctx.jobs.cleanup_once()
    assert counts["code_scans"] == 1
    assert web.client.get(f"/c/{scan_id}").status_code == 404
    assert web.client.get(f"/r/{endpoint_id}").status_code == 200


def test_sweeper_removes_only_stale_unused_upload_dirs(web: Web) -> None:
    jobs = web.ctx.jobs
    root = Path(web.ctx.settings.tmp_dir)
    root.mkdir(parents=True, exist_ok=True)
    stale = root / "pqcheckup-up-stale"
    stale.mkdir()
    (stale / "upload.zip").write_bytes(b"x")
    old = time.time() - 3600
    os.utime(stale, (old, old))
    fresh = root / "pqcheckup-up-fresh"
    fresh.mkdir()
    active = jobs.new_upload_dir()
    os.utime(active, (old, old))
    unrelated = root / "something-else"
    unrelated.mkdir()
    os.utime(unrelated, (old, old))
    assert jobs.sweep_uploads() == 1
    assert not stale.exists()
    assert fresh.exists() and active.exists() and unrelated.exists()
    jobs.discard_upload_dir(active)
    assert not active.exists()


def test_upload_dir_is_private(web: Web) -> None:
    path = web.ctx.jobs.new_upload_dir()
    try:
        assert path.name.startswith("pqcheckup-up-")
        assert (path.stat().st_mode & 0o777) == 0o700
    finally:
        web.ctx.jobs.discard_upload_dir(path)


def test_retention_cleanup_covers_all_tables(make_web: Callable[..., Web]) -> None:
    web = make_web()
    db = web.ctx.db
    web.scan_id()
    web.post("/opt-out", {"domain": "example.net"})
    now = time.time()
    db.blocklist_add(
        "gone.example",
        added_at="2020-01-01T00:00:00Z",
        expires_at="2021-01-01T00:00:00Z",
        method="manual",
    )
    later = now + 91 * 86400
    web.ctx.jobs.clock = lambda: later
    counts = web.ctx.jobs.cleanup_once()
    assert counts["endpoint_scans"] == 1
    assert counts["rate_events"] >= 1
    assert counts["optout_tokens"] == 1
    assert counts["blocklist_expired"] == 1
