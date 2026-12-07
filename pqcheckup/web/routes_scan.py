"""Endpoint scans: ``POST /scan``, result pages, status API, downloads (§8.1).

``POST /scan`` order (IMPLEMENTATION_PLAN §8.1): CSRF -> validate -> blocklist -> rate limits ->
cache or in-flight dedupe -> enqueue -> 303 to ``/r/{id}``. Only fresh scans resolve DNS up front
and count against the per-target limit.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from pqcheckup.errors import BlockedAddress, ResolutionError
from pqcheckup.models import TargetSpec
from pqcheckup.web.badge import grade_badge_svg
from pqcheckup.web.content import (
    SHELF_LIFE,
    SHELF_LIFE_VALUES,
    SITUATIONS,
    frameworks_for,
    situations_from_frameworks,
)
from pqcheckup.web.context import AppContext, get_ctx
from pqcheckup.web.db import ScanRow, parse_iso
from pqcheckup.web.jobs import (
    IP_HASH_RETENTION_S,
    MSG_BLOCKED,
    MSG_BUSY,
    MSG_UNRESOLVED,
    Busy,
)
from pqcheckup.web.routes_pages import landing_context
from pqcheckup.web.security import (
    CSRF_FIELD,
    ROBOTS_NOINDEX,
    WebError,
    retry_after_header,
    verify_csrf,
)
from pqcheckup.web.validation import (
    TargetBlocked,
    TargetRejected,
    normalize_target,
    precheck_resolution,
)
from pqcheckup.web.views import download_response, report_fragment, result_view

__all__ = ["router"]

router = APIRouter()

RESULT_HEADERS = {"cache-control": "no-store", "x-robots-tag": ROBOTS_NOINDEX}
# The badge is a public image embedded on other sites, so allow brief shared caching; still noindex.
BADGE_HEADERS = {"cache-control": "public, max-age=600", "x-robots-tag": ROBOTS_NOINDEX}
MSG_OPTED_OUT = (
    "The owner of this domain asked us not to scan it, so we cannot check it. "
    "If you own it, see the opt-out page for how to remove the block."
)
_CHECKED = {"on", "1", "true", "yes"}


@dataclass(frozen=True)
class ScanForm:
    domain: str
    port: str
    ssh: bool
    ssh_authorized: bool
    situations: tuple[str, ...]
    shelf_key: str

    @property
    def frameworks(self) -> tuple[str, ...]:
        return frameworks_for(self.situations)

    @property
    def shelf_life_years(self) -> float | None:
        return SHELF_LIFE_VALUES.get(self.shelf_key)

    @classmethod
    def parse(cls, form: FormData) -> ScanForm:
        def text(name: str, limit: int = 400) -> str:
            value = form.get(name)
            return value[:limit] if isinstance(value, str) else ""

        valid_situations = {s.key for s in SITUATIONS}
        situations = tuple(
            dict.fromkeys(
                v for v in form.getlist("situation") if isinstance(v, str) and v in valid_situations
            )
        )
        shelf = text("shelf_life", 20)
        return cls(
            domain=text("domain"),
            port=text("port", 10),
            ssh=text("ssh", 10).lower() in _CHECKED,
            ssh_authorized=text("ssh_authorized", 10).lower() in _CHECKED,
            situations=situations,
            shelf_key=shelf if shelf in SHELF_LIFE_VALUES else "",
        )

    def as_template(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "port": self.port or "443",
            "ssh": self.ssh,
            "situations": list(self.situations),
            "shelf_life": self.shelf_key,
        }


def _form_error(
    ctx: AppContext, request: Request, form: ScanForm, message: str, status: int = 400
) -> HTMLResponse:
    return ctx.page(
        request,
        "index.html",
        landing_context(ctx, form.as_template(), message),
        status=status,
    )


def _redirect(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def _submit_scan(ctx: AppContext, request: Request, form: ScanForm) -> Response:
    s = ctx.settings
    try:
        spec = normalize_target(
            form.domain,
            form.port,
            blocklist=lambda names: ctx.db.blocklist_match(names, ctx.iso_now()),
            allow_private=s.allow_private_targets,
        )
    except TargetRejected as exc:
        return _form_error(ctx, request, form, exc.message)
    except TargetBlocked as exc:
        raise WebError(403, MSG_OPTED_OUT, title="This domain has opted out") from exc
    if form.ssh and not form.ssh_authorized:
        return _form_error(
            ctx,
            request,
            form,
            "To check SSH, tick the box confirming you own this host or are authorized to test it.",
        )
    requester = ctx.requester_hash(request)
    ctx.rate_limit("scan_ip_day", requester, limit=s.rate_scan_day, window_s=86400)
    ctx.rate_limit("scan_ip_hour", requester, limit=s.rate_scan_hour, window_s=3600)

    options = ctx.jobs.endpoint_options(
        spec, ssh=form.ssh, frameworks=form.frameworks, shelf_life_years=form.shelf_life_years
    )
    reuse = ctx.jobs.find_reusable(spec, form.ssh)
    if reuse is not None:
        kind, row = reuse
        if kind == "inflight":
            return _redirect(f"/r/{row.id}")
        return _redirect(
            f"/r/{ctx.jobs.rebuild_from_cache(row, options, requester_hash=requester)}"
        )

    try:
        precheck_resolution(
            spec.host, spec.port, policy=options.ip_policy, timeout_s=s.dns_precheck_timeout_s
        )
    except BlockedAddress as exc:
        raise WebError(400, MSG_BLOCKED, title="We cannot scan this name") from exc
    except ResolutionError:
        return _form_error(ctx, request, form, MSG_UNRESOLVED)

    ctx.rate_limit(
        "scan_target_day", f"{spec.host}:{spec.port}", limit=s.rate_target_day, window_s=86400
    )
    try:
        scan_id = ctx.jobs.submit_endpoint(spec, options, ssh=form.ssh, requester_hash=requester)
    except Busy as exc:
        raise WebError(
            503, MSG_BUSY, title="Busy right now", headers=retry_after_header(60)
        ) from exc
    return _redirect(f"/r/{scan_id}")


@router.post("/scan")
async def scan_submit(request: Request) -> Response:
    ctx = get_ctx(request)
    form = await request.form(max_files=0, max_fields=40)
    verify_csrf(request, form.get(CSRF_FIELD), ctx.settings)
    parsed = ScanForm.parse(form)
    return await run_in_threadpool(_submit_scan, ctx, request, parsed)


# --------------------------------------------------------------------------- result pages
def _spec_of(row: ScanRow) -> TargetSpec:
    host, _, port = row.target.rpartition(":")
    return TargetSpec(host=host, port=int(port) if port.isdigit() else 443)


def _is_creator(ctx: AppContext, request: Request, row: ScanRow) -> bool:
    """Whether the viewer asked for this result. Only answerable while the row still has its IP
    hash, which is kept for 24 hours; after that every view counts as someone else's."""
    if not row.requester_hash:
        return False
    try:
        if parse_iso(row.created_at) < ctx.now() - IP_HASH_RETENTION_S:
            return False
    except ValueError:
        return False
    return ctx.requester_hash(request) == row.requester_hash


def _record_view(ctx: AppContext, request: Request, row: ScanRow) -> None:
    kind = "result_view_creator" if _is_creator(ctx, request, row) else "result_view_other"
    ctx.db.add_event(kind, row.id, ctx.iso_now())


@router.get("/r/{scan_id}", response_class=HTMLResponse)
def result_page(request: Request, scan_id: str) -> HTMLResponse:
    ctx = get_ctx(request)
    row = ctx.scan_or_404(scan_id, "endpoint")
    spec = _spec_of(row)
    context: dict[str, object] = {"row": row, "spec": spec, "state": row.state}
    if row.state == "done":
        report = ctx.jobs.load_report(row)
        if report is None:
            raise WebError(404, "This result is no longer available.", title="Not found")
        options = report.options
        context.update(
            view=result_view(report),
            fragment=report_fragment(report),
            share_url=f"{ctx.settings.public_url}/r/{row.id}",
            situations=SITUATIONS,
            shelf_life=SHELF_LIFE,
            chosen_situations=situations_from_frameworks(options.frameworks),
            chosen_shelf=next(
                (k for k, v in SHELF_LIFE_VALUES.items() if v == options.shelf_life_years), ""
            ),
        )
        _record_view(ctx, request, row)
    return ctx.page(request, "result.html", context, headers=RESULT_HEADERS)


@router.get("/r/{scan_id}/badge.svg")
def result_badge(request: Request, scan_id: str) -> Response:
    """Embeddable SVG grade badge for one scan (unknown ``?`` until the scan is done)."""
    row = get_ctx(request).scan_or_404(scan_id, "endpoint")
    grade = row.grade if row.state == "done" else None
    return Response(grade_badge_svg(grade), media_type="image/svg+xml", headers=BADGE_HEADERS)


@router.get("/api/r/{scan_id}/status")
def result_status(request: Request, scan_id: str) -> JSONResponse:
    row = get_ctx(request).scan_or_404(scan_id, "endpoint")
    return JSONResponse(
        {"state": row.state, "progress": row.progress or "", "grade": row.grade},
        headers=RESULT_HEADERS,
    )


def _download(request: Request, scan_id: str, kind: str, fmt: str) -> Response:
    from pqcheckup import report as report_mod

    ctx = get_ctx(request)
    row = ctx.scan_or_404(scan_id, kind)
    report = ctx.jobs.load_report(row) if row.state == "done" else None
    if report is None:
        raise WebError(404, "This report is not ready yet.", title="Not ready")
    text = report_mod.render(report, fmt, audience="web")
    ctx.db.add_event(f"download_{fmt}", row.id, ctx.iso_now())
    return download_response(report, fmt, text)


@router.get("/r/{scan_id}/report.html")
def download_html(request: Request, scan_id: str) -> Response:
    return _download(request, scan_id, "endpoint", "html")


@router.get("/r/{scan_id}/report.json")
def download_json(request: Request, scan_id: str) -> Response:
    return _download(request, scan_id, "endpoint", "json")


@router.get("/r/{scan_id}/cbom.json")
def download_cbom(request: Request, scan_id: str) -> Response:
    return _download(request, scan_id, "endpoint", "cbom")


# --------------------------------------------------------------------------- situation selector
def _refilter(ctx: AppContext, request: Request, scan_id: str, form: ScanForm) -> Response:
    row = ctx.scan_or_404(scan_id, "endpoint")
    if row.state != "done" or row.raw_json is None:
        raise WebError(404, "This result is not ready yet.", title="Not ready")
    requester = ctx.requester_hash(request)
    ctx.rate_limit("refilter_ip_hour", requester, limit=ctx.settings.rate_scan_hour, window_s=3600)
    options = ctx.jobs.endpoint_options(
        _spec_of(row),
        ssh=row.ssh,
        frameworks=form.frameworks,
        shelf_life_years=form.shelf_life_years,
    )
    return _redirect(f"/r/{ctx.jobs.rebuild_from_cache(row, options, requester_hash=requester)}")


@router.post("/r/{scan_id}/situation")
async def result_situation(request: Request, scan_id: str) -> Response:
    """Re-filter deadlines and priorities for a finished result without rescanning."""
    ctx = get_ctx(request)
    form = await request.form(max_files=0, max_fields=40)
    verify_csrf(request, form.get(CSRF_FIELD), ctx.settings)
    return await run_in_threadpool(_refilter, ctx, request, scan_id, ScanForm.parse(form))
