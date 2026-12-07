"""Continuous monitoring: subscribe a site to webhook alerts, and unsubscribe (§8.1).

``POST /watch`` validates the target and the webhook, sends a confirmation ping (which both proves
the webhook works and serves as the opt-in, since only its owner receives it), and stores the
watch. A re-check loop (``JobManager.monitor_once``) later alerts the webhook when the grade moves.
We keep only the opt-in watch list: the domain, the webhook URL and the last grade seen. No scan
result for a watched site is retained.
"""

from __future__ import annotations

import logging
import secrets

from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from pqcheckup import serialization
from pqcheckup.web import notify
from pqcheckup.web.context import AppContext, get_ctx
from pqcheckup.web.security import CSRF_FIELD, WebError, verify_csrf
from pqcheckup.web.validation import (
    TargetBlocked,
    TargetRejected,
    normalize_target,
)

__all__ = ["router"]

log = logging.getLogger("pqcheckup.web")

router = APIRouter()

NOINDEX = {"x-robots-tag": "noindex, nofollow", "cache-control": "no-store"}
_CHECKED = {"on", "1", "true", "yes"}
# A small per-target cap keeps one domain from being signed up over and over.
_PER_TARGET_WATCHES = 3


def _watch_page(
    ctx: AppContext,
    request: Request,
    *,
    domain: str = "",
    webhook_url: str = "",
    error: str | None = None,
    status: int = 200,
) -> HTMLResponse:
    return ctx.page(
        request,
        "watch.html",
        {"domain": domain, "webhook_url": webhook_url, "error": error},
        status=status,
        headers=NOINDEX,
    )


@router.get("/watch", response_class=HTMLResponse)
def watch_form(request: Request, domain: str = "") -> HTMLResponse:
    return _watch_page(get_ctx(request), request, domain=domain[:300])


def _create_watch(
    ctx: AppContext, request: Request, domain_text: str, port_text: str, ssh: bool, webhook_url: str
) -> Response:
    s = ctx.settings
    if not webhook_url:
        return _watch_page(
            ctx, request, domain=domain_text, error="Please paste a webhook URL.", status=400
        )
    try:
        spec = normalize_target(
            domain_text,
            port_text,
            blocklist=lambda names: ctx.db.blocklist_match(names, ctx.iso_now()),
            allow_private=s.allow_private_targets,
        )
    except TargetRejected as exc:
        return _watch_page(
            ctx, request, domain=domain_text, webhook_url=webhook_url, error=exc.message, status=400
        )
    except TargetBlocked as exc:
        raise WebError(
            403,
            "The owner of this domain asked us not to scan it, so we cannot watch it.",
            title="This domain has opted out",
        ) from exc

    ctx.rate_limit(
        "watch_ip_hour", ctx.requester_hash(request), limit=s.rate_form_hour, window_s=3600
    )

    target = f"{spec.host}:{spec.port}"
    if ctx.db.count_active_watches() >= s.max_watches:
        raise WebError(503, "We are watching too many sites right now. Please try again later.")
    if ctx.db.count_active_watches(target) >= _PER_TARGET_WATCHES:
        return _watch_page(
            ctx,
            request,
            domain=domain_text,
            webhook_url=webhook_url,
            error="This site already has the maximum number of watches. Stop one first.",
            status=400,
        )

    watch_id = secrets.token_urlsafe(16)
    stop_url = f"{s.public_url}/watch/{watch_id}/stop"
    try:
        notify.post_webhook(
            webhook_url,
            notify.confirmation_payload(spec.host, stop_url),
            timeout_s=s.webhook_timeout_s,
            allow_private=s.allow_private_targets,
        )
    except notify.WebhookDeliveryError:
        # Generic on purpose: the exact connect/HTTP outcome must not become an SSRF/port oracle.
        return _watch_page(
            ctx,
            request,
            domain=domain_text,
            webhook_url=webhook_url,
            error="We couldn't deliver a confirmation to that webhook. Check the URL and that it "
            "accepts a POST, then try again.",
            status=400,
        )
    except notify.WebhookError as exc:
        return _watch_page(
            ctx, request, domain=domain_text, webhook_url=webhook_url, error=str(exc), status=400
        )

    options = ctx.jobs.endpoint_options(spec, ssh=ssh, frameworks=(), shelf_life_years=None)
    ctx.db.create_watch(
        watch_id=watch_id,
        target=target,
        ssh=ssh,
        options_json=serialization.dumps(options, indent=None),
        webhook_url=webhook_url,
        created_at=ctx.iso_now(),
    )
    ctx.db.add_event("watch_created", "", ctx.iso_now())
    log.info("watch created for a target")
    return RedirectResponse("/watch/thanks", status_code=303)


def _parse(form: FormData) -> tuple[str, str, bool, str]:
    def text(name: str, limit: int) -> str:
        value = form.get(name)
        return value.strip()[:limit] if isinstance(value, str) else ""

    return (
        text("domain", 300),
        text("port", 10),
        text("ssh", 10).lower() in _CHECKED,
        text("webhook_url", 2000),
    )


@router.post("/watch")
async def watch_submit(request: Request) -> Response:
    ctx = get_ctx(request)
    form = await request.form(max_files=0, max_fields=20)
    verify_csrf(request, form.get(CSRF_FIELD), ctx.settings)
    domain, port, ssh, webhook_url = _parse(form)
    return await run_in_threadpool(_create_watch, ctx, request, domain, port, ssh, webhook_url)


@router.get("/watch/thanks", response_class=HTMLResponse)
def watch_thanks(request: Request) -> HTMLResponse:
    return get_ctx(request).page(request, "watch_thanks.html", headers=NOINDEX)


@router.get("/watch/{token}/stop", response_class=HTMLResponse)
def watch_stop(request: Request, token: str) -> HTMLResponse:
    """Unsubscribe via the capability link carried in every alert (idempotent).

    Tokens are 128-bit, so this is not brute-forceable; the rate limit just caps unauthenticated
    DB writes and log noise from anyone poking the route.
    """
    ctx = get_ctx(request)
    ctx.rate_limit(
        "watch_stop_hour",
        ctx.requester_hash(request),
        limit=max(10, ctx.settings.rate_form_hour * 4),
        window_s=3600,
    )
    stopped = False
    if 8 <= len(token) <= 64 and token.replace("-", "").replace("_", "").isalnum():
        stopped = ctx.db.deactivate_watch(token)
    return ctx.page(request, "watch_stopped.html", {"stopped": stopped}, headers=NOINDEX)
