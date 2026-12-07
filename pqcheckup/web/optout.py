"""Verified opt-out (PLAN.md §10, IMPLEMENTATION_PLAN.md §8.1, §8.4).

The domain owner proves control by publishing a token at
``https://<domain>/.well-known/pqcheckup-optout.txt``. On success the domain and all its subdomains
are blocked for two years (the ZMap norm: verify requests, let them expire) and stored results are
deleted. The fetch goes through ``pqcheckup.net.connect.fetch_https_text`` (IP-pinned, public
addresses only, no redirects), resolved through the module at call time so tests can patch it.
"""

from __future__ import annotations

import logging
import re
import secrets
from dataclasses import dataclass

from pqcheckup.errors import BlockedAddress, InvalidTarget, ResolutionError
from pqcheckup.models import IpPolicy, ScanOptions
from pqcheckup.web.config import Settings
from pqcheckup.web.db import Database, iso_at

__all__ = [
    "BLOCK_DAYS",
    "TOKEN_RE",
    "WELL_KNOWN_PATH",
    "VerifyResult",
    "apply_optout",
    "expected_line",
    "fetch_https_text",
    "issue_token",
    "verify_ownership",
]

log = logging.getLogger("pqcheckup.web.optout")

WELL_KNOWN_PATH = "/.well-known/pqcheckup-optout.txt"
LINE_PREFIX = "pqcheckup-optout="
BLOCK_DAYS = 730  # two years
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,64}$")
MAX_FILE_BYTES = 4096


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    message: str = ""


def issue_token(db: Database, domain: str, now: float) -> str:
    token = secrets.token_urlsafe(24)
    db.optout_add(domain, token, iso_at(now))
    return token


def expected_line(token: str) -> str:
    return f"{LINE_PREFIX}{token}"


def fetch_https_text(
    host: str, path: str, options: ScanOptions, *, max_bytes: int = MAX_FILE_BYTES
) -> tuple[int, str]:
    """Call the engine's fetcher via its module attribute (patchable in tests)."""
    from pqcheckup.net import connect

    return connect.fetch_https_text(host, path, options, max_bytes=max_bytes)


def verify_ownership(domain: str, token: str, settings: Settings) -> VerifyResult:
    """Fetch the well-known file and look for ``pqcheckup-optout=<token>`` on its own line."""
    options = ScanOptions(
        ip_policy=IpPolicy.ANY if settings.allow_private_targets else IpPolicy.PUBLIC_ONLY,
        timeout_s=6.0,
        user_agent=settings.user_agent,
    )
    url = f"https://{domain}{WELL_KNOWN_PATH}"
    try:
        status, text = fetch_https_text(domain, WELL_KNOWN_PATH, options, max_bytes=MAX_FILE_BYTES)
    except BlockedAddress:
        return VerifyResult(False, "This domain points to a private or reserved address.")
    except (ResolutionError, InvalidTarget):
        return VerifyResult(False, "We could not find this domain in DNS.")
    except Exception as exc:
        log.warning("opt-out fetch failed for %s: %s", domain, type(exc).__name__)
        return VerifyResult(False, f"We could not connect to {url}. Check that HTTPS works.")
    if status != 200:
        return VerifyResult(
            False, f"{url} answered with HTTP {status}. We need a 200 response, no redirects."
        )
    wanted = expected_line(token)
    lines = {line.strip() for line in text.splitlines()}
    if wanted in lines:
        return VerifyResult(True)
    return VerifyResult(False, f"We found {url}, but it does not contain the line {wanted}")


def apply_optout(db: Database, domain: str, now: float, *, method: str = "well-known") -> int:
    """Block ``domain`` (and subdomains) for two years and delete its stored results."""
    db.blocklist_add(
        domain,
        added_at=iso_at(now),
        expires_at=iso_at(now + BLOCK_DAYS * 86400),
        method=method,
    )
    deleted = db.delete_scans_for_domain(domain)
    db.delete_watches_for_domain(domain)
    db.optout_delete(domain)
    return deleted
