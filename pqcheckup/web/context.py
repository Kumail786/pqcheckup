"""Per-app services shared by the routes: settings, DB, jobs, templates and small helpers."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jinja2
from markupsafe import Markup, escape
from starlette.requests import Request
from starlette.responses import HTMLResponse

from pqcheckup.constants import VERSION
from pqcheckup.web.config import Settings
from pqcheckup.web.db import Database, GraphRow, ScanRow, iso_at
from pqcheckup.web.home import code_languages
from pqcheckup.web.jobs import JobManager
from pqcheckup.web.security import (
    WebError,
    client_ip,
    csrf_token_for,
    ip_hash,
    retry_after_header,
    set_csrf_cookie,
)

__all__ = ["AppContext", "build_env", "get_ctx"]

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"
SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")

GRADE_CLASSES = {"A": "a", "B": "b", "C": "c", "D": "d", "F": "f", "?": "unknown"}
REPO_URL = "https://github.com/Kumail786/pqcheckup"
_TICKS = re.compile(r"`([^`]+)`")


def _grade_class(grade: object) -> str:
    return "grade-" + GRADE_CLASSES.get(str(grade or "?"), "unknown")


def _ticks(text: object) -> Markup:
    """Escape ``text``, then show `backticked` parts as ``<code>`` (as the report does)."""
    escaped = str(escape("" if text is None else str(text)))
    return Markup(_TICKS.sub(r"<code>\1</code>", escaped))  # noqa: S704 - escaped above


def asset_version() -> str:
    """A short hash of the stylesheet and script, added to their URLs so a deploy that changes
    them is never shown with a copy a browser kept from before (the files carry no max-age)."""
    digest = hashlib.sha256()
    for name in ("app.css", "app.js"):
        digest.update((STATIC_DIR / name).read_bytes())
    return digest.hexdigest()[:10]


def build_env(settings: Settings) -> jinja2.Environment:
    """Jinja2 with autoescaping on for every template. Only the report fragment is ``Markup``."""
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
        auto_reload=not settings.is_production,
    )
    env.globals["site"] = {
        "version": VERSION,
        "public_url": settings.public_url,
        "contact_email": settings.contact_email,
        "audit_checkout_url": settings.audit_checkout_url,
        "production": settings.is_production,
        "max_upload_mb": settings.max_upload_mb,
        "code_retention_hours": settings.code_retention_hours,
        "result_retention_days": settings.result_retention_days,
        "repo_url": REPO_URL,
        "code_languages": code_languages(),
        "graph_enabled": settings.graph_enabled,
        "max_graph_origins": settings.max_graph_origins,
        "asset_v": asset_version(),
    }
    env.filters["grade_class"] = _grade_class
    env.filters["ticks"] = _ticks
    return env


@dataclass
class AppContext:
    settings: Settings
    db: Database
    jobs: JobManager
    env: jinja2.Environment

    # ------------------------------------------------------------------ time
    def now(self) -> float:
        return self.jobs.clock()

    def iso_now(self) -> str:
        return iso_at(self.now())

    # ------------------------------------------------------------------ identity
    def requester_hash(self, request: Request) -> str:
        return ip_hash(self.settings, client_ip(request, self.settings))

    # ------------------------------------------------------------------ rendering
    def render_error_html(self, status: int, title: str, message: str) -> str:
        return self.env.get_template("error.html").render(
            status=status, title=title, message=message, csrf_token="", nav=""
        )

    def page(
        self,
        request: Request,
        template: str,
        context: dict[str, Any] | None = None,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> HTMLResponse:
        token, is_new = csrf_token_for(request, self.settings)
        html = self.env.get_template(template).render(
            csrf_token=token, path=request.url.path, **(context or {})
        )
        response = HTMLResponse(html, status_code=status, headers=headers)
        if is_new:
            set_csrf_cookie(response, token, self.settings)
        return response

    # ------------------------------------------------------------------ guards
    def rate_limit(self, bucket: str, key: str, *, limit: int, window_s: float) -> None:
        wait = self.db.rate_hit(bucket, key, limit=limit, window_s=window_s, now=self.now())
        if wait is not None:
            minutes = max(1, round(wait / 60))
            raise WebError(
                429,
                f"You have reached the limit for now. Please try again in about {minutes} "
                f"minute{'s' if minutes != 1 else ''}.",
                title="Too many requests",
                headers=retry_after_header(wait),
            )

    def scan_or_404(self, scan_id: str, kind: str) -> ScanRow:
        if not SCAN_ID_RE.match(scan_id):
            raise WebError(404, "We could not find that result.", title="Not found")
        row = self.db.get_scan(scan_id)
        if row is None or row.kind != kind:
            raise WebError(
                404,
                "We could not find that result. Results are deleted after a while, or the link "
                "may be incomplete.",
                title="Not found",
            )
        return row

    def graph_or_404(self, graph_id: str) -> GraphRow:
        if not SCAN_ID_RE.match(graph_id):
            raise WebError(404, "We could not find that result.", title="Not found")
        row = self.db.get_graph(graph_id)
        if row is None:
            raise WebError(
                404,
                "We could not find that result. Results are deleted after a while, or the link "
                "may be incomplete.",
                title="Not found",
            )
        return row


def get_ctx(request: Request) -> AppContext:
    ctx = request.app.state.ctx
    if not isinstance(ctx, AppContext):  # pragma: no cover - wiring error
        raise RuntimeError("app context missing")
    return ctx
