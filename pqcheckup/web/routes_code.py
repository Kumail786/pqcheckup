"""Code uploads: ``GET/POST /code`` and the private ``/c/{id}`` result (§8.1, §8.2 Uploads).

1. The filename must end in ``.zip`` and the first 4 bytes must be ``PK\\x03\\x04``.
2. The upload is copied into ``mkdtemp(prefix="pqcheckup-up-")`` (0700) with a byte counter, then
   the ``UploadFile`` is closed.
3. The job reads it with ``open_zip`` (never extracted, never executed) and removes the directory
   in ``finally``. Results are private (no share box), have no snippets and expire in 24 hours.
"""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath

from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from pqcheckup.web.context import AppContext, get_ctx
from pqcheckup.web.jobs import MSG_BUSY, Busy
from pqcheckup.web.security import (
    CSRF_FIELD,
    ROBOTS_NOINDEX,
    WebError,
    retry_after_header,
    verify_csrf,
)
from pqcheckup.web.views import download_response, report_fragment, result_view

__all__ = ["router", "safe_label"]

router = APIRouter()

RESULT_HEADERS = {"cache-control": "no-store", "x-robots-tag": ROBOTS_NOINDEX}
ZIP_MAGIC = b"PK\x03\x04"
CHUNK = 1024 * 1024
_LABEL_BAD = re.compile(r"[^A-Za-z0-9._-]+")


def safe_label(filename: str) -> str:
    """Sanitised upload name used as ``CodeScanResult.root_label`` (no paths, ≤64 chars)."""
    name = PurePosixPath(filename.replace("\\", "/")).name
    name = _LABEL_BAD.sub("_", name).lstrip("._")[-64:]
    if not name.lower().endswith(".zip") or len(name) <= 4:
        return "upload.zip"
    return name


def _upload_error(ctx: AppContext, request: Request, message: str, status: int) -> HTMLResponse:
    return ctx.page(request, "code.html", {"error": message}, status=status)


async def _copy_upload(upload: UploadFile, dest: Path, limit: int) -> int:
    """Stream ``upload`` into ``dest`` (created 0600), refusing more than ``limit`` bytes."""
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    total = 0
    with os.fdopen(fd, "wb") as out:
        while chunk := await upload.read(CHUNK):
            total += len(chunk)
            if total > limit:
                raise WebError(
                    413,
                    "That zip is larger than the upload limit. Remove build output and vendored "
                    "folders, or use the free CLI instead.",
                    title="That upload is too large",
                )
            out.write(chunk)
    return total


@router.get("/code", response_class=HTMLResponse)
def code_form(request: Request) -> HTMLResponse:
    return get_ctx(request).page(request, "code.html", {"error": None})


@router.post("/code")
async def code_submit(request: Request) -> Response:
    ctx = get_ctx(request)
    s = ctx.settings
    form = await request.form(max_files=1, max_fields=10)
    upload_dir: Path | None = None
    try:
        verify_csrf(request, form.get(CSRF_FIELD), s)
        upload = form.get("archive")
        if not isinstance(upload, UploadFile) or not upload.filename:
            return _upload_error(ctx, request, "Choose a .zip file to upload.", 400)
        if not upload.filename.lower().endswith(".zip"):
            return _upload_error(ctx, request, "Only .zip files are accepted.", 400)
        if await upload.read(4) != ZIP_MAGIC:
            return _upload_error(ctx, request, "That file is not a zip archive.", 400)
        await upload.seek(0)
        requester = ctx.requester_hash(request)
        ctx.rate_limit("upload_ip_hour", requester, limit=s.rate_upload_hour, window_s=3600)
        upload_dir = ctx.jobs.new_upload_dir()
        zip_path = upload_dir / "upload.zip"
        await _copy_upload(upload, zip_path, s.max_upload_bytes)
        label = safe_label(upload.filename)
    except BaseException:
        if upload_dir is not None:
            ctx.jobs.discard_upload_dir(upload_dir)
        raise
    finally:
        await form.close()
    try:
        scan_id = await run_in_threadpool(
            ctx.jobs.submit_code, upload_dir, zip_path, label=label, requester_hash=requester
        )
    except Busy as exc:
        raise WebError(
            503, MSG_BUSY, title="Busy right now", headers=retry_after_header(60)
        ) from exc
    return RedirectResponse(f"/c/{scan_id}", status_code=303)


@router.get("/c/{scan_id}", response_class=HTMLResponse)
def code_result(request: Request, scan_id: str) -> HTMLResponse:
    ctx = get_ctx(request)
    row = ctx.scan_or_404(scan_id, "code")
    context: dict[str, object] = {"row": row, "state": row.state}
    if row.state == "done":
        report = ctx.jobs.load_report(row)
        if report is None:
            raise WebError(404, "This result is no longer available.", title="Not found")
        stats = report.code.stats if report.code else None
        context.update(view=result_view(report), fragment=report_fragment(report), stats=stats)
    return ctx.page(request, "code_result.html", context, headers=RESULT_HEADERS)


@router.get("/api/c/{scan_id}/status")
def code_status(request: Request, scan_id: str) -> JSONResponse:
    row = get_ctx(request).scan_or_404(scan_id, "code")
    return JSONResponse(
        {"state": row.state, "progress": row.progress or "", "grade": row.grade},
        headers=RESULT_HEADERS,
    )


def _download(request: Request, scan_id: str, fmt: str) -> Response:
    from pqcheckup import report as report_mod

    ctx = get_ctx(request)
    row = ctx.scan_or_404(scan_id, "code")
    report = ctx.jobs.load_report(row) if row.state == "done" else None
    if report is None:
        raise WebError(404, "This report is not ready yet.", title="Not ready")
    text = report_mod.render(report, fmt, audience="web")
    ctx.db.add_event(f"download_{fmt}", row.id, ctx.iso_now())
    return download_response(report, fmt, text)


@router.get("/c/{scan_id}/report.html")
def code_download_html(request: Request, scan_id: str) -> Response:
    return _download(request, scan_id, "html")


@router.get("/c/{scan_id}/report.json")
def code_download_json(request: Request, scan_id: str) -> Response:
    return _download(request, scan_id, "json")


@router.get("/c/{scan_id}/cbom.json")
def code_download_cbom(request: Request, scan_id: str) -> Response:
    return _download(request, scan_id, "cbom")


@router.get("/c/{scan_id}/results.sarif")
def code_download_sarif(request: Request, scan_id: str) -> Response:
    return _download(request, scan_id, "sarif")
