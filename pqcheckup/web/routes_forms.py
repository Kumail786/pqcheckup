"""Lead form (``/audit``) and verified opt-out (``/opt-out``) (§8.1).

Lead data is never logged. The honeypot field ``website`` is invisible to people; a submission
that fills it is dropped silently (bots see the normal thank-you redirect).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from pqcheckup.web import optout
from pqcheckup.web.content import BUDGETS, COUNTRIES, SITUATIONS
from pqcheckup.web.context import SCAN_ID_RE, AppContext, get_ctx
from pqcheckup.web.db import iso_at
from pqcheckup.web.jobs import OPTOUT_TOKEN_TTL_S
from pqcheckup.web.security import CSRF_FIELD, strip_controls, verify_csrf
from pqcheckup.web.validation import TargetRejected, normalize_domain

__all__ = ["router"]

log = logging.getLogger("pqcheckup.web")

router = APIRouter()

EMAIL_RE = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
HONEYPOT = "website"
NOINDEX = {"x-robots-tag": "noindex", "cache-control": "no-store"}


# --------------------------------------------------------------------------- audit lead form
@dataclass
class LeadForm:
    name: str = ""
    email: str = ""
    company: str = ""
    country: str = ""
    role: str = ""
    domains: str = ""
    frameworks: tuple[str, ...] = ()
    budget: str = ""
    message: str = ""
    scan_id: str = ""
    consent: bool = False

    @classmethod
    def parse(cls, form: FormData) -> LeadForm:
        def text(name: str, limit: int) -> str:
            value = form.get(name)
            if not isinstance(value, str):
                return ""
            return " ".join(strip_controls(value).split())[:limit]

        message = form.get("message")
        valid_fw = {s.key for s in SITUATIONS}
        scan_id = text("scan_id", 40)
        country = text("country", 10)
        budget = text("budget", 10)
        return cls(
            name=text("name", 200),
            email=text("email", 254),
            company=text("company", 200),
            country=country if country in dict(COUNTRIES) else "",
            role=text("role", 200),
            domains=text("domains", 500),
            frameworks=tuple(
                dict.fromkeys(
                    v for v in form.getlist("frameworks") if isinstance(v, str) and v in valid_fw
                )
            ),
            budget=budget if budget in dict(BUDGETS) else "",
            message=(
                strip_controls(message, keep_newlines=True).strip()[:2000]
                if isinstance(message, str)
                else ""
            ),
            scan_id=scan_id if SCAN_ID_RE.match(scan_id) else "",
            consent=text("consent", 10).lower() in {"on", "1", "yes", "true"},
        )

    def errors(self) -> list[str]:
        problems = []
        if not self.name:
            problems.append("Please tell us your name.")
        if not EMAIL_RE.match(self.email):
            problems.append("Please enter a valid email address.")
        if not self.consent:
            problems.append("Please tick the box so we may contact you about the audit.")
        return problems


def _audit_page(
    ctx: AppContext,
    request: Request,
    form: LeadForm,
    *,
    errors: list[str] | None = None,
    status: int = 200,
) -> HTMLResponse:
    return ctx.page(
        request,
        "audit.html",
        {
            "form": form,
            "errors": errors or [],
            "countries": COUNTRIES,
            "budgets": BUDGETS,
            "situations": SITUATIONS,
        },
        status=status,
    )


@router.get("/audit", response_class=HTMLResponse)
def audit_form(request: Request, scan: str = "") -> HTMLResponse:
    ctx = get_ctx(request)
    form = LeadForm()
    if SCAN_ID_RE.match(scan):
        row = ctx.db.get_scan(scan)
        if row is not None and row.state == "done":
            form.scan_id = row.id
            if row.kind == "endpoint":
                host = row.target.rpartition(":")[0]
                form.domains = host
                form.message = f"Our post-quantum readiness grade for {host} is {row.grade}."
            else:
                form.message = f"Our code scan grade is {row.grade}."
    return _audit_page(ctx, request, form)


def _store_lead(ctx: AppContext, request: Request, form: LeadForm) -> Response:
    ctx.rate_limit(
        "form_ip_hour",
        ctx.requester_hash(request),
        limit=ctx.settings.rate_form_hour,
        window_s=3600,
    )
    ctx.db.add_lead(
        created_at=ctx.iso_now(),
        consent=form.consent,
        name=form.name,
        email=form.email,
        company=form.company,
        country=form.country,
        role=form.role,
        domains=form.domains,
        frameworks=",".join(form.frameworks),
        budget=form.budget,
        message=form.message,
        scan_id=form.scan_id,
    )
    ctx.db.add_event("lead_submitted", form.scan_id, ctx.iso_now())
    return RedirectResponse("/audit/thanks", status_code=303)


@router.post("/audit")
async def audit_submit(request: Request) -> Response:
    ctx = get_ctx(request)
    raw = await request.form(max_files=0, max_fields=40)
    verify_csrf(request, raw.get(CSRF_FIELD), ctx.settings)
    honeypot = raw.get(HONEYPOT)
    if isinstance(honeypot, str) and honeypot.strip():
        log.info("lead form honeypot triggered; submission dropped")
        return RedirectResponse("/audit/thanks", status_code=303)
    form = LeadForm.parse(raw)
    problems = form.errors()
    if problems:
        return _audit_page(ctx, request, form, errors=problems, status=400)
    return await run_in_threadpool(_store_lead, ctx, request, form)


@router.get("/audit/thanks", response_class=HTMLResponse)
def audit_thanks(request: Request) -> HTMLResponse:
    return get_ctx(request).page(request, "audit_thanks.html")


# --------------------------------------------------------------------------- opt-out
def _optout_page(
    ctx: AppContext,
    request: Request,
    *,
    step: str = "start",
    domain: str = "",
    token: str = "",
    error: str | None = None,
    deleted: int = 0,
    status: int = 200,
) -> HTMLResponse:
    return ctx.page(
        request,
        "optout.html",
        {
            "step": step,
            "domain": domain,
            "token": token,
            "line": optout.expected_line(token) if token else "",
            "file_url": f"https://{domain}{optout.WELL_KNOWN_PATH}" if domain else "",
            "error": error,
            "deleted": deleted,
            "block_years": optout.BLOCK_DAYS // 365,
        },
        status=status,
        headers=NOINDEX,
    )


@router.get("/opt-out", response_class=HTMLResponse)
def optout_form(request: Request) -> HTMLResponse:
    return _optout_page(get_ctx(request), request)


def _issue(ctx: AppContext, request: Request, domain_text: str) -> HTMLResponse:
    try:
        domain = normalize_domain(domain_text)
    except TargetRejected as exc:
        return _optout_page(ctx, request, domain="", error=exc.message, status=400)
    ctx.rate_limit(
        "form_ip_hour",
        ctx.requester_hash(request),
        limit=ctx.settings.rate_form_hour,
        window_s=3600,
    )
    token = optout.issue_token(ctx.db, domain, ctx.now())
    return _optout_page(ctx, request, step="token", domain=domain, token=token)


@router.post("/opt-out")
async def optout_start(request: Request) -> Response:
    ctx = get_ctx(request)
    form = await request.form(max_files=0, max_fields=10)
    verify_csrf(request, form.get(CSRF_FIELD), ctx.settings)
    domain = form.get("domain")
    return await run_in_threadpool(
        _issue, ctx, request, domain[:300] if isinstance(domain, str) else ""
    )


def _verify(ctx: AppContext, request: Request, domain_text: str, token: str) -> HTMLResponse:
    try:
        domain = normalize_domain(domain_text)
    except TargetRejected as exc:
        return _optout_page(ctx, request, error=exc.message, status=400)
    since = iso_at(ctx.now() - OPTOUT_TOKEN_TTL_S)
    if not optout.TOKEN_RE.match(token) or not ctx.db.optout_valid(domain, token, since):
        return _optout_page(
            ctx,
            request,
            domain=domain,
            error="That code has expired or does not match this domain. Please start again.",
            status=400,
        )
    ctx.rate_limit(
        "optout_verify_hour",
        ctx.requester_hash(request),
        limit=ctx.settings.rate_form_hour * 2,
        window_s=3600,
    )
    result = optout.verify_ownership(domain, token, ctx.settings)
    if not result.ok:
        return _optout_page(
            ctx, request, step="token", domain=domain, token=token, error=result.message
        )
    deleted = optout.apply_optout(ctx.db, domain, ctx.now())
    ctx.db.add_event("optout_verified", "", ctx.iso_now())
    log.info("opt-out verified; %d stored result(s) deleted", deleted)
    return _optout_page(ctx, request, step="done", domain=domain, deleted=deleted)


@router.post("/opt-out/verify")
async def optout_verify(request: Request) -> Response:
    ctx = get_ctx(request)
    form = await request.form(max_files=0, max_fields=10)
    verify_csrf(request, form.get(CSRF_FIELD), ctx.settings)
    domain = form.get("domain")
    token = form.get("token")
    return await run_in_threadpool(
        _verify,
        ctx,
        request,
        domain[:300] if isinstance(domain, str) else "",
        token.strip()[:80] if isinstance(token, str) else "",
    )
