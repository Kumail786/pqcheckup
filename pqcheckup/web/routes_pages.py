"""Static-ish pages: landing, about, terms, privacy, health, robots, security.txt, report CSS."""

from __future__ import annotations

import importlib.resources
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

from pqcheckup.constants import RUBRIC_VERSION, VERSION
from pqcheckup.web.content import (
    PROBES,
    RUBRIC_FALLBACK,
    SHELF_LIFE,
    SITUATIONS,
    rubric_table,
    scanning_doc_table,
)
from pqcheckup.web.context import AppContext, get_ctx
from pqcheckup.web.home import home_context

__all__ = ["landing_context", "router"]

router = APIRouter()


def landing_context(
    ctx: AppContext, form: dict[str, object] | None = None, error: str | None = None
) -> dict[str, object]:
    """Everything ``index.html`` needs: the scan form plus the real data on the landing page."""
    today = datetime.fromtimestamp(ctx.now(), UTC).date()
    return {
        "situations": SITUATIONS,
        "shelf_life": SHELF_LIFE,
        "form": form or {"port": "443", "situations": [], "shelf_life": ""},
        "error": error,
        "allow_private": ctx.settings.allow_private_targets,
        **home_context(today),
    }


@router.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    ctx = get_ctx(request)
    return ctx.page(request, "index.html", landing_context(ctx))


def _rubric() -> dict[str, tuple[list[str], list[list[str]]]]:
    from pqcheckup.risk import grading

    tables: dict[str, tuple[list[str], list[list[str]]]] = {}
    for key, attr in (("base", "RUBRIC_BASE"), ("caps", "RUBRIC_CAPS"), ("code", "RUBRIC_CODE")):
        rows = list(getattr(grading, attr, []) or [])
        if not rows:
            rows = RUBRIC_FALLBACK[key]
        tables[key] = rubric_table(rows)
    return tables


@router.get("/about", response_class=HTMLResponse)
def about(request: Request) -> HTMLResponse:
    ctx = get_ctx(request)
    return ctx.page(
        request,
        "about.html",
        {
            "rubric": _rubric(),
            "rubric_version": RUBRIC_VERSION,
            "probe_doc": scanning_doc_table(),
            "probes": PROBES,
            "user_agent": ctx.settings.user_agent,
            "ssh_ident": f"SSH-2.0-pqcheckup_{VERSION}",
            "scanner_ips": ctx.settings.scanner_ips,
        },
    )


@router.get("/terms", response_class=HTMLResponse)
def terms(request: Request) -> HTMLResponse:
    return get_ctx(request).page(request, "terms.html")


@router.get("/privacy", response_class=HTMLResponse)
def privacy(request: Request) -> HTMLResponse:
    return get_ctx(request).page(request, "privacy.html")


@router.get("/healthz")
def healthz(request: Request) -> JSONResponse:
    ctx = get_ctx(request)
    db_ok = ctx.db.ping()
    body = {
        "status": "ok" if db_ok else "error",
        "db": db_ok,
        "workers": ctx.jobs.worker_count,
        "version": VERSION,
    }
    return JSONResponse(
        body, status_code=200 if db_ok else 503, headers={"cache-control": "no-store"}
    )


@router.get("/robots.txt")
def robots() -> PlainTextResponse:
    """Result pages (/r/, /c/) are NOT disallowed: a crawler must fetch one to see its noindex
    (meta tag and ``X-Robots-Tag``). A disallowed URL can still be indexed from links alone."""
    return PlainTextResponse("User-agent: *\nDisallow: /api/\n")


@router.get("/.well-known/security.txt")
def security_txt(request: Request) -> PlainTextResponse:
    s = get_ctx(request).settings
    expires = (datetime.now(UTC) + timedelta(days=365)).replace(microsecond=0)
    contact = f"mailto:{s.contact_email}" if s.contact_email else f"{s.public_url}/opt-out"
    lines = [
        f"Contact: {contact}",
        f"Expires: {expires.strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "Preferred-Languages: en",
        f"Canonical: {s.public_url}/.well-known/security.txt",
        f"Policy: {s.public_url}/about",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


@router.get("/static/report.css")
def report_css() -> Response:
    """The report stylesheet owned by ``pqcheckup.report`` (fragment mode emits no <style>)."""
    css = ""
    try:
        resource = importlib.resources.files("pqcheckup.report").joinpath("assets/report.css")
        if resource.is_file():
            css = resource.read_text(encoding="utf-8")
    except (OSError, ModuleNotFoundError):
        css = ""
    return Response(
        css or "/* report.css not available */\n",
        media_type="text/css",
        headers={"cache-control": "public, max-age=3600"},
    )
