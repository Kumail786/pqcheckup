"""``/healthz`` and settings (IMPLEMENTATION_PLAN §8.1, §8.5)."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from pathlib import Path

import pytest

from pqcheckup.constants import VERSION
from pqcheckup.web.app import create_app
from pqcheckup.web.config import ConfigError, Settings
from tests.web.conftest import TEST_SECRET, Web


def test_healthz_ok(web: Web) -> None:
    response = web.client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "db": True, "workers": 0, "version": VERSION}
    assert response.headers["cache-control"] == "no-store"


def test_healthz_reports_workers(make_web: Callable[..., Web]) -> None:
    web = make_web(sync_jobs=False, workers=3)
    assert web.client.get("/healthz").json()["workers"] == 3


def test_healthz_db_failure_is_503(web: Web, tmp_path: Path) -> None:
    web.ctx.db.path = str(tmp_path / "missing-dir" / "x.db")
    response = web.client.get("/healthz")
    assert response.status_code == 503
    assert response.json()["db"] is False


# --------------------------------------------------------------------------- settings
PROD_ENV = {
    "PQCHECKUP_ENV": "production",
    "PQCHECKUP_SECRET_KEY": "s" * 32,
    "PQCHECKUP_PUBLIC_URL": "https://pqcheckup.example",
    "PQCHECKUP_CONTACT_EMAIL": "security@pqcheckup.example",
}


def test_from_env_defaults() -> None:
    s = Settings.from_env({})
    assert s.env == "development" and not s.is_production
    assert s.public_url == "http://localhost:8080"
    assert s.db_path == "./build/pqcheckup.db"
    assert (s.workers, s.max_queue, s.cache_ttl_s) == (4, 50, 3600)
    assert (s.rate_scan_hour, s.rate_scan_day, s.rate_target_day) == (10, 30, 30)
    assert (s.rate_upload_hour, s.rate_form_hour, s.max_upload_mb) == (5, 5, 20)
    assert (s.result_retention_days, s.code_retention_hours) == (90, 24)
    assert (s.code_memory_mb, s.code_hard_limit_s) == (384, 135.0)
    assert s.trust_proxy == "none" and s.contact_email == "" and s.scanner_ips == ()
    assert s.allow_private_targets is False and s.sync_jobs is False
    assert s.secret_generated and len(s.secret_key) >= 32
    assert s.log_level == "INFO"


def test_from_env_parses_everything() -> None:
    s = Settings.from_env(
        {
            "PQCHECKUP_DB_PATH": "/data/pqcheckup.db",
            "PQCHECKUP_TMP_DIR": "/tmp/x",
            "PQCHECKUP_WORKERS": "2",
            "PQCHECKUP_MAX_QUEUE": "9",
            "PQCHECKUP_CACHE_TTL_S": "60",
            "PQCHECKUP_RATE_SCAN_HOUR": "1",
            "PQCHECKUP_RATE_SCAN_DAY": "2",
            "PQCHECKUP_RATE_TARGET_DAY": "3",
            "PQCHECKUP_RATE_UPLOAD_HOUR": "4",
            "PQCHECKUP_RATE_FORM_HOUR": "6",
            "PQCHECKUP_MAX_UPLOAD_MB": "7",
            "PQCHECKUP_RESULT_RETENTION_DAYS": "8",
            "PQCHECKUP_CODE_RETENTION_HOURS": "10",
            "PQCHECKUP_CODE_MEMORY_MB": "0",
            "PQCHECKUP_TRUST_PROXY": "fly",
            "PQCHECKUP_SCANNER_IPS": "198.51.100.1, 2001:db8::1",
            "PQCHECKUP_ALLOW_PRIVATE_TARGETS": "1",
            "PQCHECKUP_SYNC_JOBS": "true",
            "PQCHECKUP_LOG_LEVEL": "debug",
            "PQCHECKUP_PUBLIC_URL": "https://scan.example/",
        }
    )
    assert s.db_path == "/data/pqcheckup.db" and s.tmp_dir == "/tmp/x"
    assert (s.workers, s.max_queue, s.cache_ttl_s) == (2, 9, 60)
    assert (s.rate_scan_hour, s.rate_scan_day, s.rate_target_day) == (1, 2, 3)
    assert (s.rate_upload_hour, s.rate_form_hour, s.max_upload_mb) == (4, 6, 7)
    assert (s.result_retention_days, s.code_retention_hours) == (8, 10)
    assert s.code_memory_mb == 0
    assert s.trust_proxy == "fly" and s.scanner_ips == ("198.51.100.1", "2001:db8::1")
    assert s.allow_private_targets and s.sync_jobs and s.log_level == "DEBUG"
    assert s.public_url == "https://scan.example"
    assert s.code_body_cap == 8 * 1024 * 1024 and s.max_upload_bytes == 7 * 1024 * 1024


def test_production_valid() -> None:
    s = Settings.from_env(PROD_ENV)
    assert s.is_production and s.public_origin == "https://pqcheckup.example"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"PQCHECKUP_SECRET_KEY": ""}, "SECRET_KEY"),
        ({"PQCHECKUP_SECRET_KEY": "short"}, "SECRET_KEY"),
        ({"PQCHECKUP_PUBLIC_URL": "http://pqcheckup.example"}, "https"),
        ({"PQCHECKUP_CONTACT_EMAIL": ""}, "CONTACT_EMAIL"),
        ({"PQCHECKUP_ALLOW_PRIVATE_TARGETS": "1"}, "ALLOW_PRIVATE_TARGETS"),
        ({"PQCHECKUP_SYNC_JOBS": "1"}, "SYNC_JOBS"),
    ],
)
def test_production_is_strict(change: dict[str, str], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        Settings.from_env({**PROD_ENV, **change})


@pytest.mark.parametrize(
    "env",
    [
        {"PQCHECKUP_WORKERS": "zero"},
        {"PQCHECKUP_WORKERS": "0"},
        {"PQCHECKUP_TRUST_PROXY": "x-forwarded-for"},
        {"PQCHECKUP_ENV": "staging"},
        {"PQCHECKUP_PUBLIC_URL": "localhost:8080"},
        {"PQCHECKUP_PUBLIC_URL": "https://x.example/path"},
        {"PQCHECKUP_SYNC_JOBS": "maybe"},
        {"PQCHECKUP_LOG_LEVEL": "LOUD"},
        {"PQCHECKUP_CONTACT_EMAIL": "nobody"},
    ],
)
def test_invalid_settings_rejected(env: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        Settings.from_env(env)


def test_create_app_refuses_unsafe_production(tmp_path: Path) -> None:
    unsafe = Settings(
        env="production",
        secret_key=TEST_SECRET,
        public_url="https://pqcheckup.example",
        contact_email="security@pqcheckup.example",
        allow_private_targets=True,
        db_path=str(tmp_path / "x.db"),
    )
    with pytest.raises(ConfigError):
        create_app(unsafe)
    with pytest.raises(ConfigError):
        create_app(dataclasses.replace(unsafe, allow_private_targets=False, secret_generated=True))


def test_db_schema_and_migrations(web: Web) -> None:
    with web.ctx.db.connect() as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        version = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
    expected = {
        "scans",
        "leads",
        "blocklist",
        "optout_tokens",
        "rate_events",
        "events",
        "watches",
        "graphs",
        "country_hits",
    }
    assert expected <= tables
    assert mode == "wal" and version == 4
    assert web.ctx.db.migrate() == 4  # idempotent
