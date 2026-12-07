"""CSP and security headers on every response; CSRF; body limits; safe errors and logs."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator

import pytest

from pqcheckup.web import routes_pages
from pqcheckup.web.security import CSP, CSRF_COOKIE, DOWNLOAD_HTML_CSP
from tests.web.conftest import TEST_SECRET, Web, make_zip

EXPECTED = {
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "referrer-policy": "same-origin",
    "x-frame-options": "DENY",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cross-origin-opener-policy": "same-origin",
}

PROD = {
    "env": "production",
    "secret_key": TEST_SECRET,
    "public_url": "https://pqcheckup.example",
    "contact_email": "security@pqcheckup.example",
    "sync_jobs": False,  # refused in production
}


def assert_security_headers(response, *, csp: str = CSP) -> None:  # type: ignore[no-untyped-def]
    for name, value in EXPECTED.items():
        expected = csp if name == "content-security-policy" else value
        assert response.headers.get(name) == expected, (name, response.request.url)


def test_csp_is_exactly_the_plan() -> None:
    assert CSP == (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; "
        "base-uri 'none'"
    )


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/code",
        "/graph",
        "/audit",
        "/audit/thanks",
        "/opt-out",
        "/about",
        "/terms",
        "/privacy",
        "/healthz",
        "/robots.txt",
        "/.well-known/security.txt",
        "/static/app.css",
        "/static/app.js",
        "/static/favicon.svg",
        "/static/report.css",
        "/static/missing.css",
        "/does-not-exist",
        "/r/not-a-valid-id",
        "/r/AAAAAAAAAAAAAAAAAAAAAA",
        "/api/r/AAAAAAAAAAAAAAAAAAAAAA/status",
        "/c/AAAAAAAAAAAAAAAAAAAAAA",
    ],
)
def test_headers_on_every_get(web: Web, path: str) -> None:
    response = web.client.get(path)
    assert_security_headers(response)
    assert "strict-transport-security" not in response.headers


def test_headers_on_error_responses(web: Web) -> None:
    assert_security_headers(web.client.post("/scan", data={"domain": "example.org"}))  # 403
    assert_security_headers(web.client.post("/scan", content=b"x" * 20_000))  # 413
    assert_security_headers(web.client.put("/"))  # 405
    scan_id = web.scan_id()
    assert_security_headers(web.client.get(f"/r/{scan_id}"))
    assert_security_headers(web.client.get(f"/api/r/{scan_id}/status"))


def test_headers_and_safe_page_on_crash(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: object) -> None:
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(routes_pages, "scanning_doc_table", boom)
    response = web.client.get("/about")
    assert response.status_code == 500
    assert_security_headers(response)
    assert "secret internal detail" not in response.text
    assert "Something went wrong" in response.text


def test_hsts_only_in_production(make_web: Callable[..., Web]) -> None:
    prod = make_web(base_url="https://testserver", **PROD)
    response = prod.client.get("/")
    assert response.headers["strict-transport-security"] == "max-age=31536000"
    assert_security_headers(response)


def test_result_pages_are_noindex(web: Web) -> None:
    scan_id = web.scan_id()
    for path in (f"/r/{scan_id}", f"/api/r/{scan_id}/status"):
        response = web.client.get(path)
        assert response.headers["x-robots-tag"] == "noindex, nofollow"
        assert response.headers["cache-control"] == "no-store"
    assert (
        '<meta name="robots" content="noindex, nofollow">' in web.client.get(f"/r/{scan_id}").text
    )


def test_html_download_is_sandboxed_attachment(web: Web) -> None:
    scan_id = web.scan_id()
    response = web.client.get(f"/r/{scan_id}/report.html")
    assert response.status_code == 200
    assert response.headers["content-disposition"] == 'attachment; filename="pqcheckup-report.html"'
    assert response.headers["content-security-policy"] == DOWNLOAD_HTML_CSP
    assert response.headers["content-security-policy"].startswith("sandbox")
    assert response.headers["x-content-type-options"] == "nosniff"


# --------------------------------------------------------------------------- CSRF
def test_csrf_cookie_attributes(web: Web) -> None:
    response = web.client.get("/")
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{CSRF_COOKIE}=")
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie or "SameSite=Strict" in cookie
    assert "Secure" not in cookie
    # A valid cookie is reused, not replaced.
    assert "set-cookie" not in web.client.get("/about").headers


def test_csrf_cookie_secure_in_production(make_web: Callable[..., Web]) -> None:
    prod = make_web(base_url="https://testserver", **PROD)
    assert "Secure" in prod.client.get("/").headers["set-cookie"]


@pytest.mark.parametrize(
    ("path", "data"),
    [
        ("/scan", {"domain": "example.org", "port": "443"}),
        ("/graph", {"domain": "example.org"}),
        ("/audit", {"name": "A", "email": "a@example.org", "consent": "on"}),
        ("/opt-out", {"domain": "example.org"}),
        ("/opt-out/verify", {"domain": "example.org", "token": "x" * 32}),
    ],
)
def test_post_without_csrf_is_403(web: Web, path: str, data: dict[str, str]) -> None:
    web.client.get("/")  # has a cookie, but the form has no token
    response = web.post(path, data, csrf=False)
    assert response.status_code == 403
    assert web.scanner.endpoint_calls == []


def test_upload_without_csrf_is_403_and_leaves_nothing(web: Web) -> None:
    web.client.get("/")
    response = web.upload(make_zip(), csrf=False)
    assert response.status_code == 403
    assert web.upload_dirs() == []


def test_csrf_token_must_match_cookie(web: Web) -> None:
    token = web.csrf()
    # Replace the jar's valid cookie outright: on httpx >= 0.28 a plain set() keeps the original
    # alongside the new one, so the server would still see the good cookie.
    web.client.cookies.clear()
    web.client.cookies.set(CSRF_COOKIE, token + "x")
    assert web.post("/scan", {"domain": "example.org", "csrf_token": token}).status_code == 403


def test_csrf_forged_unsigned_cookie_rejected(web: Web) -> None:
    web.client.cookies.set(CSRF_COOKIE, "attacker.chosen")
    response = web.client.post(
        "/scan", data={"domain": "example.org", "csrf_token": "attacker.chosen"}
    )
    assert response.status_code == 403


def test_csrf_missing_cookie_rejected(web: Web) -> None:
    token = web.csrf()
    web.client.cookies.clear()
    assert (
        web.client.post("/scan", data={"domain": "example.org", "csrf_token": token}).status_code
        == 403
    )


def test_valid_csrf_accepted(web: Web) -> None:
    assert web.scan().status_code == 303


def test_origin_checked_in_production(make_web: Callable[..., Web]) -> None:
    prod = make_web(base_url="https://testserver", **PROD)
    token = prod.csrf()
    data = {"domain": "example.org", "port": "443", "csrf_token": token}
    evil = prod.client.post("/scan", data=data, headers={"Origin": "https://evil.example"})
    assert evil.status_code == 403
    ok = prod.client.post("/scan", data=data, headers={"Origin": "https://pqcheckup.example"})
    assert ok.status_code == 303
    no_origin = prod.client.post("/scan", data={**data, "domain": "example.net"})
    assert no_origin.status_code == 303
    # Opaque origins (sandboxed frames, data: URLs, or any page with Referrer-Policy:
    # no-referrer) send "Origin: null". It is refused, which is why the site's own pages
    # must not use no-referrer (Chrome then sends "null" on our own forms).
    null = prod.client.post(
        "/scan", data={**data, "domain": "example.com"}, headers={"Origin": "null"}
    )
    assert null.status_code == 403


def test_referrer_policy_keeps_same_origin_form_posts_working() -> None:
    # Regression (first deploy, 6 Dec 2026): no-referrer made every real browser's scan
    # form post arrive with "Origin: null" and get a 403 in production.
    from pqcheckup.web.security import BASE_HEADERS

    policy = dict(BASE_HEADERS)["referrer-policy"]
    assert policy in {"same-origin", "strict-origin", "strict-origin-when-cross-origin"}


# --------------------------------------------------------------------------- body limits
def test_body_over_16kb_rejected(web: Web) -> None:
    token = web.csrf()
    response = web.client.post(
        "/scan", data={"csrf_token": token, "domain": "a" * 17_000, "port": "443"}
    )
    assert response.status_code == 413
    assert web.scanner.endpoint_calls == []


def test_streamed_body_over_limit_rejected(web: Web) -> None:
    def chunks() -> Iterator[bytes]:
        for _ in range(40):
            yield b"domain=" + b"a" * 1000

    response = web.client.post(
        "/audit", content=chunks(), headers={"content-type": "application/x-www-form-urlencoded"}
    )
    assert response.status_code == 413


def test_invalid_content_length_rejected(web: Web) -> None:
    response = web.client.post("/scan", content=b"x", headers={"content-length": "-5"})
    assert response.status_code in (400, 413)


# --------------------------------------------------------------------------- logging
def test_request_log_has_no_ip_or_query(
    make_web: Callable[..., Web], caplog: pytest.LogCaptureFixture
) -> None:
    web = make_web(trust_proxy="fly")
    with caplog.at_level(logging.INFO, logger="pqcheckup.web"):
        web.client.get(
            "/about?email=alice%40example.org", headers={"Fly-Client-IP": "203.0.113.77"}
        )
        scan_id = web.scan_id(headers={"Fly-Client-IP": "203.0.113.77"})
        web.client.get(f"/r/{scan_id}")
    text = caplog.text
    assert "GET /about 200" in text
    assert "GET /r/{scan_id} 200" in text
    assert "203.0.113.77" not in text and "testclient" not in text
    assert "alice" not in text and "email=" not in text
