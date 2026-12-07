"""Outbound webhook alerts for continuous monitoring.

A watch sends a JSON POST to a user-supplied URL (Slack, Discord or any endpoint). The payload
carries both ``text`` (Slack) and ``content`` (Discord) so an incoming webhook of either renders
it, plus structured fields for generic consumers.

SSRF guard: the URL must be ``https`` and its host must resolve to a public address, re-checked
right before each send (the engine's own resolver, so DNS-rebinding and private ranges are caught
the same way a scan target is). Redirects are refused so a 30x cannot bounce the POST inward.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from pqcheckup.errors import BlockedAddress, ResolutionError
from pqcheckup.models import IpPolicy
from pqcheckup.web.validation import precheck_resolution

WEBHOOK_TIMEOUT_S = 6.0
_MAX_RESPONSE_BYTES = 2048
_UA = "pqcheckup-monitor/0.1 (+https://pqcheckup.com/about)"


class WebhookError(Exception):
    """A webhook URL is invalid, blocked, or did not accept the POST."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None  # refuse every redirect: a 30x must not bounce the POST to a new host


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect())


def check_webhook_url(
    url: str, *, timeout_s: float, allow_private: bool = False
) -> tuple[str, int]:
    """Validate scheme and resolve the host to a public address. Returns ``(host, port)``.

    Raises :class:`WebhookError` with a user-safe message.
    """
    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise WebhookError("The webhook URL must start with https://")
    host = parts.hostname
    if not host:
        raise WebhookError("That webhook URL has no host.")
    port = parts.port or 443
    policy = IpPolicy.ANY if allow_private else IpPolicy.PUBLIC_ONLY
    try:
        precheck_resolution(host, port, policy=policy, timeout_s=timeout_s)
    except BlockedAddress as exc:
        raise WebhookError("That webhook host is not allowed.") from exc
    except ResolutionError as exc:
        raise WebhookError("We could not resolve that webhook host.") from exc
    return host, port


def post_webhook(
    url: str,
    payload: dict[str, object],
    *,
    timeout_s: float = WEBHOOK_TIMEOUT_S,
    allow_private: bool = False,
) -> None:
    """POST ``payload`` as JSON to ``url``. Raises :class:`WebhookError` on any failure.

    The URL is re-validated here, so callers never reach a private address even if the stored
    URL changed meaning since it was saved.
    """
    check_webhook_url(url, timeout_s=timeout_s, allow_private=allow_private)
    body = json.dumps(payload).encode("utf-8")
    # check_webhook_url has already enforced https and a public host.
    request = urllib.request.Request(  # noqa: S310 - scheme restricted to https above
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": _UA},
    )
    try:
        with _opener().open(request, timeout=timeout_s) as response:
            response.read(_MAX_RESPONSE_BYTES)
            status = response.status
    except urllib.error.HTTPError as exc:
        raise WebhookError(f"The webhook returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise WebhookError("We could not reach that webhook.") from exc
    if not 200 <= status < 300:
        raise WebhookError(f"The webhook returned HTTP {status}.")


def _message(text: str) -> dict[str, object]:
    # "text" is read by Slack, "content" by Discord; each ignores the other's key.
    return {"text": text, "content": text}


def confirmation_payload(domain: str, stop_url: str) -> dict[str, object]:
    return {
        **_message(
            f"✅ You are now watching {domain} with Post-Quantum Checkup. "
            f"We will alert you here if its post-quantum grade changes. "
            f"Stop anytime: {stop_url}"
        ),
        "event": "watch_confirmed",
        "domain": domain,
        "stop_url": stop_url,
    }


def grade_change_payload(
    domain: str,
    old_grade: str,
    new_grade: str,
    result_url: str,
    stop_url: str,
    deadline: str | None,
) -> dict[str, object]:
    worse = _is_worse(new_grade, old_grade)
    icon = "⚠️" if worse else "✅"
    verb = "dropped" if worse else "improved"
    line = f"{icon} Post-Quantum Checkup: {domain} {verb} from grade {old_grade} to {new_grade}."
    if deadline:
        line += f" Nearest deadline: {deadline}."
    line += f" Re-check: {result_url} · Stop: {stop_url}"
    return {
        **_message(line),
        "event": "grade_change",
        "domain": domain,
        "old_grade": old_grade,
        "new_grade": new_grade,
        "result_url": result_url,
        "stop_url": stop_url,
    }


_GRADE_ORDER = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4, "?": 5}


def _is_worse(new: str, old: str) -> bool:
    return _GRADE_ORDER.get(new, 5) > _GRADE_ORDER.get(old, 5)
