"""Security controls for the web app (IMPLEMENTATION_PLAN.md §8.2).

* **CSRF:** signed double-submit cookie ``pqck_csrf`` (32 random bytes plus an HMAC of the secret,
  ``HttpOnly``, ``SameSite=Strict``, ``Secure`` in production) that must equal the hidden form
  field; in production a present ``Origin`` header must equal ``PQCHECKUP_PUBLIC_URL``.
* **Headers** on every response, including errors, static files and 413/500 pages.
* **Body limits:** ``Content-Length`` and streamed bytes are counted; 21 MB on ``/code``,
  16 KB elsewhere; over the cap returns 413.
* **Client identity:** ``HMAC(secret, ip)``; ``Fly-Client-IP`` is trusted only when
  ``PQCHECKUP_TRUST_PROXY=fly``; with ``local`` (Caddy on the same host or Docker network) the last
  ``X-Forwarded-For`` entry is trusted only from a loopback or private peer. Raw IPs are never
  stored or logged.
* **Logging:** method, route template, status and duration only (no IPs, no query strings, no
  result ids). Result ids are secret links, so other log lines name a result by
  :func:`log_ref` (a short SHA-256), never by its id.
* **Indexing:** every ``/r/``, ``/c/``, ``/api/r/`` and ``/api/c/`` response (pages, downloads,
  status JSON, errors) carries ``X-Robots-Tag: noindex, nofollow``. ``robots.txt`` does not
  block those paths, so crawlers can see that header.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import logging
import math
import secrets
import time
import unicodedata
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from pqcheckup.models import utc_timestamp
from pqcheckup.web.config import Settings

if TYPE_CHECKING:
    from pqcheckup.web.db import Database
    from pqcheckup.web.geo import GeoResolver

__all__ = [
    "CSP",
    "CSRF_COOKIE",
    "CSRF_FIELD",
    "DOWNLOAD_HTML_CSP",
    "RESULT_PATH_PREFIXES",
    "ROBOTS_NOINDEX",
    "BodyLimitMiddleware",
    "BodyTooLarge",
    "RequestLogMiddleware",
    "SecurityHeadersMiddleware",
    "WebError",
    "client_ip",
    "csrf_token_for",
    "ip_hash",
    "ip_key",
    "log_ref",
    "set_csrf_cookie",
    "strip_controls",
    "verify_csrf",
]

log = logging.getLogger("pqcheckup.web")

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; "
    "base-uri 'none'"
)
# Downloaded HTML reports: sandboxed (no scripts, opaque origin); their CSS is inline by design.
DOWNLOAD_HTML_CSP = (
    "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
)
BASE_HEADERS: tuple[tuple[str, str], ...] = (
    ("x-content-type-options", "nosniff"),
    # same-origin, not no-referrer: under no-referrer browsers send "Origin: null" on our own
    # form posts, which the production Origin check must refuse. Other sites still get no
    # referrer, so report URLs never leak through outbound links.
    ("referrer-policy", "same-origin"),
    ("x-frame-options", "DENY"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
    ("cross-origin-opener-policy", "same-origin"),
)
HSTS = "max-age=31536000"
ROBOTS_NOINDEX = "noindex, nofollow"
# Private result pages, their downloads and their status APIs.
RESULT_PATH_PREFIXES = ("/r/", "/c/", "/api/r/", "/api/c/")

CSRF_COOKIE = "pqck_csrf"
CSRF_FIELD = "csrf_token"
_CSRF_MAX_LEN = 200

ErrorRenderer = Callable[[int, str, str], str]


class WebError(Exception):
    """An expected error rendered as a friendly page (or JSON under ``/api/``)."""

    def __init__(
        self,
        status: int,
        message: str,
        *,
        title: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.status = status
        self.message = message
        self.title = title
        self.headers = dict(headers or {})
        super().__init__(message)


class BodyTooLarge(HTTPException):
    def __init__(self) -> None:
        super().__init__(status_code=413, detail="Request body too large")


# --------------------------------------------------------------------------- text hygiene
# Bidi overrides/isolates can make text display differently from what it contains.
_BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def strip_controls(text: str, *, keep_newlines: bool = False, replacement: str = " ") -> str:
    """Replace C0/C1 control characters (and bidi overrides) with ``replacement``.

    With ``keep_newlines``, line breaks are normalized to ``\\n`` and kept, tabs become spaces.
    Used on visitor-supplied text that may later reach an operator's terminal.
    """
    if keep_newlines:
        text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    out = []
    for ch in text:
        if (keep_newlines and ch == "\n") or not (
            unicodedata.category(ch) == "Cc" or ch in _BIDI_CONTROLS
        ):
            out.append(ch)
        else:
            out.append(replacement)
    return "".join(out)


# --------------------------------------------------------------------------- client identity
def client_ip(request: Request, settings: Settings) -> str:
    """The requester's IP.

    * ``fly``: ``Fly-Client-IP``, set by Fly's edge proxy.
    * ``local``: the last ``X-Forwarded-For`` entry, which our own reverse proxy (Caddy) appends,
      and only when the socket peer is that proxy (a loopback or private address). A client that
      reaches the app directly cannot choose its identity, and entries a client sends ahead of
      the proxy's own are ignored.
    * otherwise: the socket peer.
    """
    peer = request.client.host if request.client else "unknown"
    if settings.trust_proxy == "fly":
        forwarded = request.headers.get("fly-client-ip", "").strip()
        if forwarded:
            return forwarded[:64]
    elif settings.trust_proxy == "local" and _is_local_peer(peer):
        last = request.headers.get("x-forwarded-for", "").rsplit(",", 1)[-1].strip()
        if last:
            return last[:64]
    return peer


def _is_local_peer(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private


def ip_key(ip: str) -> str:
    """The identity used for rate limits: IPv4 as is, IPv6 by its /64 prefix.

    One IPv6 subscriber usually gets a whole /64, so keying by full address would let a client
    rotate through 2**64 addresses to escape every per-IP limit. IPv4-mapped IPv6
    (``::ffff:a.b.c.d``) counts as the IPv4 address. Unparseable values are used verbatim.
    """
    text = ip.strip().removeprefix("[").removesuffix("]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


def ip_hash(settings: Settings, ip: str) -> str:
    """Keyed hash of :func:`ip_key`. The raw IP is never stored."""
    key = ip_key(ip).encode()
    return hmac.new(settings.secret_bytes, b"ip|" + key, hashlib.sha256).hexdigest()[:32]


def log_ref(scan_id: str) -> str:
    """How logs name a result: the first 10 hex digits of SHA-256 of its id.

    Result ids are capability links (anyone with one can open the result), so they never go to
    a log. The 40-bit digest is enough to match log lines to each other and, for an operator who
    already has the id, to a row; it cannot be turned back into the id.
    """
    return hashlib.sha256(scan_id.encode("utf-8", "replace")).hexdigest()[:10]


# --------------------------------------------------------------------------- CSRF
def _csrf_sig(settings: Settings, token: str) -> str:
    return hmac.new(settings.secret_bytes, b"csrf|" + token.encode(), hashlib.sha256).hexdigest()[
        :32
    ]


def _new_csrf_value(settings: Settings) -> str:
    token = secrets.token_urlsafe(32)
    return f"{token}.{_csrf_sig(settings, token)}"


def _csrf_value_valid(settings: Settings, value: str) -> bool:
    if not value or len(value) > _CSRF_MAX_LEN or not value.isascii():
        return False
    token, _, sig = value.rpartition(".")
    if not token:
        return False
    return hmac.compare_digest(sig.encode(), _csrf_sig(settings, token).encode())


def csrf_token_for(request: Request, settings: Settings) -> tuple[str, bool]:
    """``(token, is_new)``: the visitor's valid cookie value, or a fresh one to set."""
    current = request.cookies.get(CSRF_COOKIE, "")
    if _csrf_value_valid(settings, current):
        return current, False
    return _new_csrf_value(settings), True


def set_csrf_cookie(response: Response, value: str, settings: Settings) -> None:
    response.set_cookie(
        CSRF_COOKIE,
        value,
        httponly=True,
        samesite="strict",
        secure=settings.is_production,
        path="/",
    )


def verify_csrf(request: Request, form_value: object, settings: Settings) -> None:
    """Raise ``WebError(403)`` unless the form token matches the signed cookie (and Origin)."""
    if settings.is_production:
        origin = request.headers.get("origin")
        if origin is not None and origin.strip().lower().rstrip("/") != settings.public_origin:
            raise WebError(403, "This form was sent from another site, so we refused it.")
    cookie = request.cookies.get(CSRF_COOKIE, "")
    field = form_value if isinstance(form_value, str) else ""
    if not (
        cookie
        and field
        and cookie.isascii()
        and field.isascii()
        and hmac.compare_digest(cookie.encode(), field.encode())
        and _csrf_value_valid(settings, cookie)
    ):
        raise WebError(
            403,
            "Your session expired or cookies are blocked. Reload the page and try again.",
            title="Please reload the page",
        )


# --------------------------------------------------------------------------- rate limits
def retry_after_header(seconds: float) -> dict[str, str]:
    return {"Retry-After": str(max(1, math.ceil(seconds)))}


# --------------------------------------------------------------------------- middleware
def _route_template(scope: Scope) -> str:
    route = scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) and path else "<unmatched>"


class SecurityHeadersMiddleware:
    """Adds the security headers to every response and turns crashes into a safe 500 page."""

    def __init__(self, app: ASGIApp, *, production: bool, render_error: ErrorRenderer) -> None:
        self.app = app
        self.production = production
        self.render_error = render_error

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                if "content-security-policy" not in headers:
                    headers["content-security-policy"] = CSP
                for name, value in BASE_HEADERS:
                    headers[name] = value
                if str(scope.get("path", "")).startswith(RESULT_PATH_PREFIXES):
                    headers["x-robots-tag"] = ROBOTS_NOINDEX
                if self.production:
                    headers["strict-transport-security"] = HSTS
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        except Exception:
            log.exception("unhandled error: %s %s", scope.get("method"), _route_template(scope))
            if started:
                raise
            body = self.render_error(
                500, "Something went wrong", "Please try again in a few minutes."
            )
            response = HTMLResponse(body, status_code=500, headers={"cache-control": "no-store"})
            await response(scope, receive, send_with_headers)


class BodyLimitMiddleware:
    """413 when ``Content-Length`` or the streamed body exceeds the per-path cap."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        default_limit: int,
        path_limits: Mapping[str, int],
        render_error: ErrorRenderer,
    ) -> None:
        self.app = app
        self.default_limit = default_limit
        self.path_limits = dict(path_limits)
        self.render_error = render_error

    def _too_large(self) -> HTMLResponse:
        body = self.render_error(
            413, "That upload is too large", "The file is over the size limit for this form."
        )
        return HTMLResponse(body, status_code=413, headers={"connection": "close"})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.path_limits.get(scope["path"], self.default_limit)
        declared = Headers(scope=scope).get("content-length")
        if declared is not None:
            try:
                declared_n = int(declared)
            except ValueError:
                declared_n = -1
            if declared_n < 0:
                await HTMLResponse(
                    self.render_error(400, "Bad request", "Invalid Content-Length header."),
                    status_code=400,
                )(scope, receive, send)
                return
            if declared_n > limit:
                await self._too_large()(scope, receive, send)
                return
        received = 0
        started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise BodyTooLarge
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except BodyTooLarge:
            if started:
                raise
            await self._too_large()(scope, receive, send)


class RequestLogMiddleware:
    """One log line per request: method, route template, status, duration. Nothing else."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = time.perf_counter()
        status = 500

        async def capture(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, capture)
        finally:
            elapsed_ms = (time.perf_counter() - start) * 1000
            log.info(
                "%s %s %d %.0fms", scope.get("method"), _route_template(scope), status, elapsed_ms
            )


class GeoCountMiddleware:
    """Count one aggregate hit per page request, by country derived from the IP in memory.

    Static assets, the health check, the status API and well-known paths are skipped. The raw IP
    is never stored: only :meth:`Database.bump_country` runs, keeping a per-country total. A
    lookup or write failure never affects the response.
    """

    _SKIP_PREFIXES = ("/static", "/api", "/.well-known")
    _SKIP_EXACT = frozenset({"/healthz", "/robots.txt", "/sitemap.xml", "/favicon.ico"})

    def __init__(
        self, app: ASGIApp, *, resolver: GeoResolver, db: Database, settings: Settings
    ) -> None:
        self.app = app
        self.resolver = resolver
        self.db = db
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        status = 500

        async def capture(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, capture)
        finally:
            with contextlib.suppress(Exception):
                self._count(scope, status)

    def _count(self, scope: Scope, status: int) -> None:
        if scope.get("method") not in ("GET", "POST") or status >= 500:
            return
        path = scope.get("path", "")
        if path in self._SKIP_EXACT or path.startswith(self._SKIP_PREFIXES):
            return
        country = self.resolver.country(client_ip(Request(scope), self.settings))
        if country:
            self.db.bump_country(country, at=utc_timestamp())
