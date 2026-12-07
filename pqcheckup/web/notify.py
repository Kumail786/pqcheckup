"""Outbound webhook alerts for continuous monitoring.

A watch sends a JSON POST to a user-supplied URL (Slack, Discord or any endpoint). The payload
carries both ``text`` (Slack) and ``content`` (Discord) so an incoming webhook of either renders
it, plus structured fields for generic consumers.

SSRF guard: the URL must be ``https`` on port 443 or 8443, its host is resolved once under
``PUBLIC_ONLY`` (every answer must be public), and the POST is sent over a socket **pinned to that
one resolved IP** via the engine's ``open_tcp`` (which re-checks the address). The hostname string
never reaches a stdlib HTTP client, so there is no second DNS lookup to rebind: the request lands
on the exact IP we validated, or nowhere. Delivery outcomes are not reported back to the submitter,
so the feature cannot be used as an open/closed/status oracle against other hosts.
"""

from __future__ import annotations

import json
import logging
import ssl
import time
from urllib.parse import urlsplit

from pqcheckup.errors import BlockedAddress, ResolutionError
from pqcheckup.models import IpPolicy, ResolvedTarget
from pqcheckup.net.connect import (
    SocketWatchdog,
    describe_socket_error,
    make_verified_context,
    open_tcp,
)
from pqcheckup.net.httpget import host_header
from pqcheckup.net.resolve import resolve

log = logging.getLogger("pqcheckup.web")

WEBHOOK_TIMEOUT_S = 6.0
ALLOWED_PORTS = frozenset({443, 8443})
_UA = "pqcheckup-monitor/0.1 (+https://pqcheckup.com/about)"


class WebhookError(Exception):
    """A webhook URL is invalid or not allowed. The message is safe to show the submitter."""


class WebhookDeliveryError(WebhookError):
    """We could not deliver to a valid, public webhook (connect/TLS/HTTP failure).

    Its message is deliberately generic: the specific outcome (refused, timeout, HTTP status) must
    not leak back to the submitter, or the feature becomes a connectivity/status oracle.
    """


def _parse_target(url: str) -> tuple[str, int, str]:
    """``(host, port, path_with_query)`` after enforcing https and an allowed port."""
    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise WebhookError("The webhook URL must start with https://")
    host = parts.hostname
    if not host:
        raise WebhookError("That webhook URL has no host.")
    try:
        port = parts.port or 443
    except ValueError as exc:
        raise WebhookError("That webhook URL has an invalid port.") from exc
    if port not in ALLOWED_PORTS:
        raise WebhookError("The webhook URL must use port 443 or 8443.")
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if len(path) > 2048 or any(c in path for c in " \r\n\t"):
        raise WebhookError("That webhook URL is malformed.")
    return host, port, path


def _resolve_public(
    host: str, port: int, timeout_s: float, allow_private: bool
) -> tuple[ResolvedTarget, IpPolicy]:
    policy = IpPolicy.ANY if allow_private else IpPolicy.PUBLIC_ONLY
    try:
        return resolve(host, port, policy, timeout_s), policy
    except BlockedAddress as exc:
        raise WebhookError("That webhook host is not allowed.") from exc
    except ResolutionError as exc:
        raise WebhookError("We could not resolve that webhook host.") from exc


def check_webhook_url(
    url: str, *, timeout_s: float, allow_private: bool = False
) -> tuple[str, int]:
    """Validate scheme, port and public resolution without sending. Returns ``(host, port)``.

    Raises :class:`WebhookError` with a user-safe message. Used for pre-validation and tests.
    """
    host, port, _ = _parse_target(url)
    _resolve_public(host, port, timeout_s, allow_private)
    return host, port


def _read_status(tls: ssl.SSLSocket, deadline: float) -> int | None:
    data = b""
    while b"\r\n" not in data and len(data) < 256:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        tls.settimeout(left)
        chunk = tls.recv(128)
        if not chunk:
            break
        data += chunk
    first = data.split(b"\r\n", 1)[0].split(b" ", 2)
    if len(first) >= 2 and first[0].startswith(b"HTTP/"):
        try:
            return int(first[1])
        except ValueError:
            return None
    return None


def post_webhook(
    url: str,
    payload: dict[str, object],
    *,
    timeout_s: float = WEBHOOK_TIMEOUT_S,
    allow_private: bool = False,
) -> None:
    """POST ``payload`` as JSON to ``url`` over an IP-pinned, certificate-verified connection.

    Raises :class:`WebhookError` for a bad/unresolvable/blocked URL (safe to show), or
    :class:`WebhookDeliveryError` for a connect/TLS/HTTP failure (generic message only).
    """
    host, port, path = _parse_target(url)
    target, policy = _resolve_public(host, port, timeout_s, allow_private)
    body = json.dumps(payload).encode("utf-8")
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host_header(host, port)}\r\n"
        f"User-Agent: {_UA}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Accept: application/json\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", errors="replace") + body
    deadline = time.monotonic() + timeout_s
    try:
        # open_tcp connects ONLY to target.ip (the pinned, validated address) and re-checks it.
        sock = open_tcp(target, timeout_s, policy, port=port)
    except BlockedAddress as exc:
        raise WebhookError("That webhook host is not allowed.") from exc
    except OSError as exc:
        log.info("webhook delivery failed to connect: %s", describe_socket_error(exc))
        raise WebhookDeliveryError("could not deliver to the webhook") from exc
    ctx = make_verified_context(None)
    ctx.check_hostname = True
    try:
        with SocketWatchdog(sock, deadline), ctx.wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(request)
            status = _read_status(tls, deadline)
    except (OSError, ValueError) as exc:
        log.info("webhook delivery failed: %s", describe_socket_error(exc))
        raise WebhookDeliveryError("could not deliver to the webhook") from exc
    finally:
        sock.close()
    if status is None or not 200 <= status < 300:
        raise WebhookDeliveryError("the webhook did not accept the message")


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
