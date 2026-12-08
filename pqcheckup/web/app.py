"""FastAPI application factory and ``pqcheckup-web`` entry point (IMPLEMENTATION_PLAN.md §4, §8).

Owner: workstream D. Signatures are frozen. ``Settings`` comes from ``pqcheckup.web.config`` and
``ScannerPort`` from ``pqcheckup.ports`` (frozen contract).
"""

from __future__ import annotations

import argparse
import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.staticfiles import StaticFiles

from pqcheckup.constants import VERSION
from pqcheckup.ports import ScannerPort
from pqcheckup.web import (
    routes_code,
    routes_forms,
    routes_graph,
    routes_pages,
    routes_scan,
    routes_watch,
)
from pqcheckup.web.config import Settings
from pqcheckup.web.context import AppContext, build_env, get_ctx
from pqcheckup.web.db import Database
from pqcheckup.web.geo import load_resolver
from pqcheckup.web.jobs import EngineScanner, JobManager
from pqcheckup.web.security import (
    BodyLimitMiddleware,
    GeoCountMiddleware,
    RequestLogMiddleware,
    SecurityHeadersMiddleware,
    WebError,
)

__all__ = ["create_app", "run"]

log = logging.getLogger("pqcheckup.web")

STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_BODY_LIMIT = 16 * 1024

_STATUS_TEXT = {
    400: ("Bad request", "We could not understand that request."),
    403: ("Not allowed", "That request is not allowed."),
    404: ("Page not found", "We could not find that page."),
    405: ("Not allowed", "That method is not allowed here."),
    413: ("That upload is too large", "The file is over the size limit for this form."),
    429: ("Too many requests", "Please slow down and try again in a few minutes."),
    503: ("Busy right now", "Please try again in a minute."),
}


def _error_response(
    request: Request,
    status: int,
    title: str,
    message: str,
    headers: dict[str, str] | None = None,
) -> Response:
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": message}, status_code=status, headers=headers)
    return get_ctx(request).page(
        request,
        "error.html",
        {"status": status, "title": title, "message": message},
        status=status,
        headers=headers,
    )


def _install_error_handlers(app: FastAPI) -> None:
    async def web_error(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, WebError)  # noqa: S101 - registered for WebError only
        title = exc.title or _STATUS_TEXT.get(exc.status, ("Error", ""))[0]
        return _error_response(request, exc.status, title, exc.message, exc.headers)

    async def http_error(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, StarletteHTTPException)  # noqa: S101
        title, message = _STATUS_TEXT.get(exc.status_code, ("Error", "Something went wrong."))
        headers = dict(exc.headers) if exc.headers else None
        return _error_response(request, exc.status_code, title, message, headers)

    async def validation_error(request: Request, exc: Exception) -> Response:
        title, message = _STATUS_TEXT[400]
        return _error_response(request, 400, title, message)

    app.add_exception_handler(WebError, web_error)
    app.add_exception_handler(StarletteHTTPException, http_error)
    app.add_exception_handler(RequestValidationError, validation_error)


def create_app(settings: Settings | None = None, *, scanner: ScannerPort | None = None) -> FastAPI:
    """Build the app; ``settings`` default to ``Settings.from_env()``, ``scanner`` to the engine."""
    settings = settings if settings is not None else Settings.from_env()
    settings.validate()
    db = Database(settings.db_path)
    db.migrate()
    jobs = JobManager(settings, db, scanner if scanner is not None else EngineScanner())
    ctx = AppContext(settings=settings, db=db, jobs=jobs, env=build_env(settings))

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        jobs.start()
        try:
            yield
        finally:
            jobs.stop(wait=False)

    app = FastAPI(
        title="Post-Quantum Checkup",
        version=VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
        telemetry={"tracing": False, "metrics": False, "logs": False},
    )
    app.state.ctx = ctx
    _install_error_handlers(app)
    app.include_router(routes_pages.router)
    app.include_router(routes_scan.router)
    app.include_router(routes_code.router)
    app.include_router(routes_forms.router)
    app.include_router(routes_watch.router)
    app.include_router(routes_graph.router)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    # Added innermost first: request log (outermost) -> headers -> body limit -> app.
    app.add_middleware(
        BodyLimitMiddleware,
        default_limit=DEFAULT_BODY_LIMIT,
        path_limits={"/code": settings.code_body_cap},
        render_error=ctx.render_error_html,
    )
    app.add_middleware(
        SecurityHeadersMiddleware,
        production=settings.is_production,
        render_error=ctx.render_error_html,
    )
    resolver = load_resolver() if settings.geo_enabled else None
    if resolver is not None:
        app.add_middleware(GeoCountMiddleware, resolver=resolver, db=ctx.db, settings=settings)
    app.add_middleware(RequestLogMiddleware)
    return app


def run(argv: Sequence[str] | None = None) -> None:
    """Parse ``--host``/``--port`` and run uvicorn (``access_log=False``)."""
    import uvicorn

    parser = argparse.ArgumentParser(
        prog="pqcheckup-web", description="Run the Post-Quantum Checkup web app."
    )
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="port (default 8080)")
    args = parser.parse_args(argv)

    settings = Settings.from_env()
    logging.basicConfig(
        level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    if settings.secret_generated:
        log.warning("PQCHECKUP_SECRET_KEY is not set; using a random per-process key (dev only)")
    app = create_app(settings)
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        access_log=False,
        proxy_headers=False,
        server_header=False,
        log_level=settings.log_level.lower(),
        workers=1,
    )
