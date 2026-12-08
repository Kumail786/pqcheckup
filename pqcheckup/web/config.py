"""Web app settings from ``PQCHECKUP_*`` environment variables (IMPLEMENTATION_PLAN.md §8.5).

``Settings.from_env()`` parses and validates every variable. In production
(``PQCHECKUP_ENV=production``) startup is strict: a secret of at least 32 characters, an https
public URL and a contact email are required, and the test-only switches are refused.
"""

from __future__ import annotations

import os
import secrets
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

__all__ = ["ConfigError", "Settings"]

_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off", ""})
_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
MIN_SECRET_LEN = 32


class ConfigError(ValueError):
    """A ``PQCHECKUP_*`` variable is missing or invalid."""


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(f"{name} must be 0 or 1, got {raw!r}")


def _int(env: Mapping[str, str], name: str, default: int, *, minimum: int = 0) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {value}")
    return value


@dataclass(frozen=True, kw_only=True)
class Settings:
    """Runtime configuration. Build with :meth:`from_env`; tests may use ``dataclasses.replace``."""

    env: str = "development"
    secret_key: str = ""
    public_url: str = "http://localhost:8080"
    db_path: str = "./build/pqcheckup.db"
    tmp_dir: str = ""
    workers: int = 4
    max_queue: int = 50
    cache_ttl_s: int = 3600
    rate_scan_hour: int = 10
    rate_scan_day: int = 30
    rate_target_day: int = 30
    rate_upload_hour: int = 5
    rate_form_hour: int = 5
    max_upload_mb: int = 20
    # Address-space cap for the code-scan child process (Linux only; 0 = no cap).
    code_memory_mb: int = 384
    result_retention_days: int = 90
    code_retention_hours: int = 24
    monitor_enabled: bool = True
    max_watches: int = 500
    # Connection-graph scans (the site plus the external origins its page loads).
    graph_enabled: bool = True
    max_graph_origins: int = 12
    geo_enabled: bool = True
    trust_proxy: str = "none"
    contact_email: str = ""
    # Optional https payment link (e.g. a hosted checkout page) shown after an audit request.
    audit_checkout_url: str = ""
    scanner_ips: tuple[str, ...] = ()
    allow_private_targets: bool = False
    sync_jobs: bool = False
    log_level: str = "INFO"
    # Not environment-driven; tests shorten them.
    cleanup_interval_s: float = 600.0
    endpoint_hard_budget_s: float = 90.0
    # A graph scan runs N+1 endpoint scans, so it gets a larger wall-clock kill than one scan.
    graph_hard_budget_s: float = 120.0
    # Monitoring: per-watch re-check cadence, watches processed per pass, webhook limits.
    monitor_interval_s: float = 86400.0
    monitor_batch: int = 3
    # Monitor scans run inline in the cleanup thread; keep their wall-clock kill shorter than a
    # user scan so a slow watched host can stall cleanup for at most batch * this.
    monitor_scan_budget_s: float = 25.0
    deadline_alert_days: int = 30
    webhook_timeout_s: float = 6.0
    webhook_max_fails: int = 5
    # Wall-clock kill limit for one code-scan child: the 120 s engine budget plus a grace period.
    code_hard_limit_s: float = 135.0
    dns_precheck_timeout_s: float = 3.0
    # Set by __post_init__ when no secret was given (dev only; refused in production).
    secret_generated: bool = False

    def __post_init__(self) -> None:
        if not self.secret_key:
            object.__setattr__(self, "secret_key", secrets.token_urlsafe(48))
            object.__setattr__(self, "secret_generated", True)
        if not self.tmp_dir:
            object.__setattr__(self, "tmp_dir", tempfile.gettempdir())
        object.__setattr__(self, "public_url", self.public_url.rstrip("/"))

    # ------------------------------------------------------------------ derived
    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def secret_bytes(self) -> bytes:
        return self.secret_key.encode("utf-8")

    @property
    def public_origin(self) -> str:
        """``scheme://host[:port]`` of :attr:`public_url` (compared with the ``Origin`` header)."""
        parts = urlsplit(self.public_url)
        return f"{parts.scheme}://{parts.netloc}".lower()

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def code_body_cap(self) -> int:
        """Request-body cap on ``POST /code``: the upload limit plus 1 MiB of multipart framing."""
        return (self.max_upload_mb + 1) * 1024 * 1024

    @property
    def user_agent(self) -> str:
        from pqcheckup.constants import VERSION

        return f"pqcheckup/{VERSION} (post-quantum readiness check; +{self.public_url}/about)"

    # ------------------------------------------------------------------ construction
    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Parse ``PQCHECKUP_*`` variables (§8.5) and run :meth:`validate`."""
        env = os.environ if environ is None else environ
        trust = env.get("PQCHECKUP_TRUST_PROXY", "none").strip().lower() or "none"
        settings = cls(
            env=env.get("PQCHECKUP_ENV", "development").strip().lower() or "development",
            secret_key=env.get("PQCHECKUP_SECRET_KEY", ""),
            public_url=env.get("PQCHECKUP_PUBLIC_URL", "http://localhost:8080").strip(),
            db_path=env.get("PQCHECKUP_DB_PATH", "./build/pqcheckup.db").strip(),
            tmp_dir=env.get("PQCHECKUP_TMP_DIR", "").strip(),
            workers=_int(env, "PQCHECKUP_WORKERS", 4, minimum=1),
            max_queue=_int(env, "PQCHECKUP_MAX_QUEUE", 50, minimum=1),
            cache_ttl_s=_int(env, "PQCHECKUP_CACHE_TTL_S", 3600),
            rate_scan_hour=_int(env, "PQCHECKUP_RATE_SCAN_HOUR", 10, minimum=1),
            rate_scan_day=_int(env, "PQCHECKUP_RATE_SCAN_DAY", 30, minimum=1),
            rate_target_day=_int(env, "PQCHECKUP_RATE_TARGET_DAY", 30, minimum=1),
            rate_upload_hour=_int(env, "PQCHECKUP_RATE_UPLOAD_HOUR", 5, minimum=1),
            rate_form_hour=_int(env, "PQCHECKUP_RATE_FORM_HOUR", 5, minimum=1),
            max_upload_mb=_int(env, "PQCHECKUP_MAX_UPLOAD_MB", 20, minimum=1),
            code_memory_mb=_int(env, "PQCHECKUP_CODE_MEMORY_MB", 384),
            result_retention_days=_int(env, "PQCHECKUP_RESULT_RETENTION_DAYS", 90, minimum=1),
            code_retention_hours=_int(env, "PQCHECKUP_CODE_RETENTION_HOURS", 24, minimum=1),
            monitor_enabled=_bool(env, "PQCHECKUP_MONITOR_ENABLED", True),
            graph_enabled=_bool(env, "PQCHECKUP_GRAPH_ENABLED", True),
            max_graph_origins=_int(env, "PQCHECKUP_MAX_GRAPH_ORIGINS", 12, minimum=1),
            geo_enabled=_bool(env, "PQCHECKUP_GEO_ENABLED", True),
            max_watches=_int(env, "PQCHECKUP_MAX_WATCHES", 500, minimum=1),
            trust_proxy=trust,
            contact_email=env.get("PQCHECKUP_CONTACT_EMAIL", "").strip(),
            audit_checkout_url=env.get("PQCHECKUP_AUDIT_CHECKOUT_URL", "").strip(),
            scanner_ips=tuple(
                ip.strip()
                for ip in env.get("PQCHECKUP_SCANNER_IPS", "").replace(";", ",").split(",")
                if ip.strip()
            ),
            allow_private_targets=_bool(env, "PQCHECKUP_ALLOW_PRIVATE_TARGETS", False),
            sync_jobs=_bool(env, "PQCHECKUP_SYNC_JOBS", False),
            log_level=env.get("PQCHECKUP_LOG_LEVEL", "INFO").strip().upper() or "INFO",
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        """Raise :class:`ConfigError` for unsafe or inconsistent settings."""
        if self.env not in {"development", "production"}:
            raise ConfigError(f"PQCHECKUP_ENV must be development or production, got {self.env!r}")
        if self.trust_proxy not in {"none", "fly", "local"}:
            raise ConfigError(
                f"PQCHECKUP_TRUST_PROXY must be none, fly or local, got {self.trust_proxy!r}"
            )
        if self.log_level not in _LOG_LEVELS:
            raise ConfigError(f"PQCHECKUP_LOG_LEVEL must be one of {sorted(_LOG_LEVELS)}")
        parts = urlsplit(self.public_url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ConfigError("PQCHECKUP_PUBLIC_URL must be an absolute http(s) URL")
        if parts.query or parts.fragment or parts.path not in {"", "/"}:
            raise ConfigError("PQCHECKUP_PUBLIC_URL must be an origin without a path or query")
        if not self.db_path:
            raise ConfigError("PQCHECKUP_DB_PATH must not be empty")
        if self.contact_email and ("@" not in self.contact_email or "\n" in self.contact_email):
            raise ConfigError("PQCHECKUP_CONTACT_EMAIL must be an email address")
        if self.audit_checkout_url:
            url = self.audit_checkout_url
            link = urlsplit(url)
            if link.scheme != "https" or not link.netloc or any(c.isspace() for c in url):
                raise ConfigError("PQCHECKUP_AUDIT_CHECKOUT_URL must be an https URL")
        if not self.is_production:
            return
        if self.secret_generated or len(self.secret_key) < MIN_SECRET_LEN:
            raise ConfigError(
                f"PQCHECKUP_SECRET_KEY is required in production (at least {MIN_SECRET_LEN} chars)"
            )
        if parts.scheme != "https":
            raise ConfigError("PQCHECKUP_PUBLIC_URL must use https in production")
        if not self.contact_email:
            raise ConfigError("PQCHECKUP_CONTACT_EMAIL is required in production")
        if self.allow_private_targets:
            raise ConfigError("PQCHECKUP_ALLOW_PRIVATE_TARGETS must not be set in production")
        if self.sync_jobs:
            raise ConfigError("PQCHECKUP_SYNC_JOBS must not be set in production")
