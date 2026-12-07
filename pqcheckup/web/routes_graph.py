"""Connection-graph scans: ``GET/POST /graph`` and the ``/g/{id}`` result.

A connection-graph scan grades a site AND the external origins its home page loads (CDNs, fonts,
analytics, frames, APIs), then reports the weakest link. Same submit shape as ``/scan``: CSRF ->
validate -> blocklist -> rate limits -> DNS precheck -> enqueue -> 303 to ``/g/{id}``. The result is
unlisted and expires with the normal result retention.
"""

from __future__ import annotations

from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from pqcheckup.errors import BlockedAddress, ResolutionError
from pqcheckup.models import IpPolicy
from pqcheckup.web.context import AppContext, get_ctx
from pqcheckup.web.jobs import MSG_BLOCKED, MSG_BUSY, MSG_UNRESOLVED, Busy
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

__all__ = ["router"]

router = APIRouter()

RESULT_HEADERS = {"cache-control": "no-store", "x-robots-tag": ROBOTS_NOINDEX}
MSG_OPTED_OUT = (
    "The owner of this domain asked us not to scan it, so we cannot check it. "
    "If you own it, see the opt-out page for how to remove the block."
)


def _require_enabled(ctx: AppContext) -> None:
    if not ctx.settings.graph_enabled:
        raise WebError(404, "We could not find that page.", title="Not found")


def _form(
    ctx: AppContext,
    request: Request,
    *,
    domain: str = "",
    error: str | None = None,
    status: int = 200,
) -> HTMLResponse:
    return ctx.page(
        request, "graph.html", {"row": None, "domain": domain, "error": error}, status=status
    )


@router.get("/graph", response_class=HTMLResponse)
def graph_form(request: Request) -> HTMLResponse:
    ctx = get_ctx(request)
    _require_enabled(ctx)
    domain = request.query_params.get("domain", "")[:400]
    return _form(ctx, request, domain=domain)


def _submit(ctx: AppContext, request: Request, form: FormData) -> Response:
    s = ctx.settings
    raw = form.get("domain")
    domain_text = raw[:400] if isinstance(raw, str) else ""
    try:
        spec = normalize_target(
            domain_text,
            blocklist=lambda names: ctx.db.blocklist_match(names, ctx.iso_now()),
            allow_private=s.allow_private_targets,
        )
    except TargetRejected as exc:
        return _form(ctx, request, domain=domain_text, error=exc.message, status=400)
    except TargetBlocked as exc:
        raise WebError(403, MSG_OPTED_OUT, title="This domain has opted out") from exc

    requester = ctx.requester_hash(request)
    ctx.rate_limit("graph_ip_day", requester, limit=s.rate_scan_day, window_s=86400)
    ctx.rate_limit("graph_ip_hour", requester, limit=s.rate_scan_hour, window_s=3600)

    policy = IpPolicy.ANY if s.allow_private_targets else IpPolicy.PUBLIC_ONLY
    try:
        precheck_resolution(spec.host, spec.port, policy=policy, timeout_s=s.dns_precheck_timeout_s)
    except BlockedAddress as exc:
        raise WebError(400, MSG_BLOCKED, title="We cannot scan this name") from exc
    except ResolutionError:
        return _form(ctx, request, domain=domain_text, error=MSG_UNRESOLVED, status=400)

    try:
        graph_id = ctx.jobs.submit_graph(spec, requester_hash=requester)
    except Busy as exc:
        raise WebError(
            503, MSG_BUSY, title="Busy right now", headers=retry_after_header(60)
        ) from exc
    return RedirectResponse(f"/g/{graph_id}", status_code=303)


@router.post("/graph")
async def graph_submit(request: Request) -> Response:
    ctx = get_ctx(request)
    _require_enabled(ctx)
    form = await request.form(max_files=0, max_fields=20)
    verify_csrf(request, form.get(CSRF_FIELD), ctx.settings)
    return await run_in_threadpool(_submit, ctx, request, form)


@router.get("/g/{graph_id}", response_class=HTMLResponse)
def graph_result(request: Request, graph_id: str) -> HTMLResponse:
    ctx = get_ctx(request)
    row = ctx.graph_or_404(graph_id)
    context: dict[str, object] = {
        "row": row,
        "state": row.state,
        "domain": "",
        "error": row.error,
        "graph": None,
        "share_url": f"{ctx.settings.public_url}/g/{row.id}",
    }
    if row.state == "done":
        graph = ctx.jobs.load_graph(row)
        if graph is None:
            raise WebError(404, "This result is no longer available.", title="Not found")
        context["graph"] = graph
        ctx.db.add_event("graph_view", row.id, ctx.iso_now())
    return ctx.page(request, "graph.html", context, headers=RESULT_HEADERS)


@router.get("/api/g/{graph_id}/status")
def graph_status(request: Request, graph_id: str) -> JSONResponse:
    row = get_ctx(request).graph_or_404(graph_id)
    return JSONResponse(
        {"state": row.state, "progress": row.progress or "", "grade": row.grade},
        headers=RESULT_HEADERS,
    )
