"""Verified opt-out: token, well-known file check (mocked fetch), blocklist, deletion."""

from __future__ import annotations

import html
import re
import sys
import types
from collections.abc import Callable
from dataclasses import dataclass, field

import pytest

from pqcheckup.errors import BlockedAddress
from pqcheckup.models import IpPolicy, ScanOptions
from pqcheckup.web.optout import WELL_KNOWN_PATH
from tests.web.conftest import Web

TOKEN_RE = re.compile(r'id="optout-line" type="text" readonly value="pqcheckup-optout=([^"]+)"')


@dataclass
class FakeFetch:
    status: int = 200
    body: str = ""
    error: BaseException | None = None
    calls: list[tuple[str, str, ScanOptions, int]] = field(default_factory=list)

    def __call__(
        self, host: str, path: str, options: ScanOptions, *, max_bytes: int = 4096
    ) -> tuple[int, str]:
        self.calls.append((host, path, options, max_bytes))
        if self.error is not None:
            raise self.error
        return self.status, self.body


@pytest.fixture
def fetch(monkeypatch: pytest.MonkeyPatch) -> FakeFetch:
    """Patch ``pqcheckup.net.connect.fetch_https_text`` (stub module while A is building it)."""
    fake = FakeFetch()
    try:
        from pqcheckup.net import connect
    except ImportError:
        connect = types.ModuleType("pqcheckup.net.connect")  # type: ignore[assignment]
        monkeypatch.setitem(sys.modules, "pqcheckup.net.connect", connect)
        import pqcheckup.net

        monkeypatch.setattr(pqcheckup.net, "connect", connect, raising=False)
    monkeypatch.setattr(connect, "fetch_https_text", fake, raising=False)
    return fake


def _start(web: Web, domain: str) -> str:
    response = web.post("/opt-out", {"domain": domain})
    assert response.status_code == 200, response.text[:400]
    match = TOKEN_RE.search(response.text)
    assert match, "token not shown"
    return html.unescape(match.group(1))


def test_optout_page(web: Web) -> None:
    text = web.client.get("/opt-out").text
    assert "Opt out of scanning" in text and 'action="/opt-out"' in text


def test_token_issued_and_instructions_shown(web: Web) -> None:
    response = web.post("/opt-out", {"domain": "https://Owner.Example.com/"})
    text = response.text
    assert "https://owner.example.com/.well-known/pqcheckup-optout.txt" in text
    token = TOKEN_RE.search(text).group(1)  # type: ignore[union-attr]
    assert re.fullmatch(r"[A-Za-z0-9_-]{32}", token)
    assert response.headers["x-robots-tag"] == "noindex"


def test_verified_optout_blocks_and_deletes(web: Web, fetch: FakeFetch) -> None:
    kept = web.scan_id("unrelated.example.net")
    gone = [web.scan_id("owner.example.com"), web.scan_id("www.owner.example.com")]
    token = _start(web, "owner.example.com")
    fetch.body = f"# Post-Quantum Checkup opt-out\npqcheckup-optout={token}\n"
    response = web.post("/opt-out/verify", {"domain": "owner.example.com", "token": token})
    assert response.status_code == 200
    assert "is opted out" in response.text
    assert "We deleted 2 stored results" in response.text
    # The fetch went to the well-known path, public addresses only.
    host, path, options, max_bytes = fetch.calls[0]
    assert (host, path, max_bytes) == ("owner.example.com", WELL_KNOWN_PATH, 4096)
    assert options.ip_policy == IpPolicy.PUBLIC_ONLY
    # Blocklisted for two years, results deleted, others kept.
    entries = {e["domain"]: e for e in web.ctx.db.blocklist_list()}
    assert entries["owner.example.com"]["method"] == "well-known"
    assert entries["owner.example.com"]["expires_at"][:4] >= "2028"
    for scan_id in gone:
        assert web.ctx.db.get_scan(scan_id) is None
        assert web.client.get(f"/r/{scan_id}").status_code == 404
    assert web.ctx.db.get_scan(kept) is not None
    # New scans of the domain or any subdomain are refused.
    assert web.scan("owner.example.com").status_code == 403
    assert web.scan("api.owner.example.com").status_code == 403
    # The token is single-use.
    again = web.post("/opt-out/verify", {"domain": "owner.example.com", "token": token})
    assert again.status_code == 400


@pytest.mark.parametrize(
    ("status", "body", "message"),
    [
        (200, "pqcheckup-optout=wrong-token-value-here-xx", "does not contain the line"),
        (404, "not found", "HTTP 404"),
        (301, "", "HTTP 301"),
    ],
)
def test_failed_verification_does_not_block(
    web: Web, fetch: FakeFetch, status: int, body: str, message: str
) -> None:
    token = _start(web, "owner.example.com")
    fetch.status, fetch.body = status, body
    response = web.post("/opt-out/verify", {"domain": "owner.example.com", "token": token})
    assert response.status_code == 200
    assert message in response.text
    assert web.ctx.db.blocklist_list() == []
    assert web.scan("owner.example.com").status_code == 303


@pytest.mark.parametrize(
    "error",
    [BlockedAddress("owner.example.com", "10.0.0.1", "private"), ConnectionRefusedError()],
)
def test_fetch_errors_are_reported(web: Web, fetch: FakeFetch, error: BaseException) -> None:
    token = _start(web, "owner.example.com")
    fetch.error = error
    response = web.post("/opt-out/verify", {"domain": "owner.example.com", "token": token})
    assert response.status_code == 200
    assert 'class="alert alert-error"' in response.text
    assert web.ctx.db.blocklist_list() == []


def test_token_for_another_domain_rejected(web: Web, fetch: FakeFetch) -> None:
    token = _start(web, "owner.example.com")
    fetch.body = f"pqcheckup-optout={token}"
    response = web.post("/opt-out/verify", {"domain": "victim.example.org", "token": token})
    assert response.status_code == 400
    assert fetch.calls == []
    assert web.ctx.db.blocklist_list() == []


def test_expired_token_rejected(web: Web, fetch: FakeFetch) -> None:
    import time

    token = _start(web, "owner.example.com")
    later = time.time() + 49 * 3600
    web.ctx.jobs.clock = lambda: later
    fetch.body = f"pqcheckup-optout={token}"
    response = web.post("/opt-out/verify", {"domain": "owner.example.com", "token": token})
    assert response.status_code == 400
    assert fetch.calls == []


def test_optout_rejects_ip_and_reserved_names(web: Web) -> None:
    for domain in ("10.0.0.1", "intranet.local", ""):
        assert web.post("/opt-out", {"domain": domain}).status_code == 400


def test_optout_rate_limited(make_web: Callable[..., Web]) -> None:
    web = make_web(rate_form_hour=2)
    assert web.post("/opt-out", {"domain": "a.example.com"}).status_code == 200
    assert web.post("/opt-out", {"domain": "b.example.com"}).status_code == 200
    assert web.post("/opt-out", {"domain": "c.example.com"}).status_code == 429
