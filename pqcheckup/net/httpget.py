"""Minimal, bounded HTTP/1.1 client over an already-open (TLS) socket.

Used for probe #18 (``HEAD /`` for platform fingerprints) and for the web opt-out fetch. It never
follows redirects, never reads more than 16 KiB of headers, and never reads more body than asked.
"""

from __future__ import annotations

import contextlib
import re
import socket
import ssl
import time
from dataclasses import dataclass, field

from pqcheckup.models import ResolvedTarget, ScanOptions
from pqcheckup.net.connect import (
    ConnectionGate,
    SocketWatchdog,
    describe_socket_error,
    make_unverified_context,
    open_tcp,
)
from pqcheckup.net.ipguard import parse_ip

__all__ = [
    "MAX_HEADERS",
    "MAX_HEADER_BYTES",
    "MAX_HEADER_VALUE",
    "HeaderFetch",
    "HttpResponse",
    "fetch_headers",
    "http_request",
    "normalize_headers",
]

MAX_HEADER_BYTES = 16 * 1024
MAX_HEADERS = 40
MAX_HEADER_VALUE = 256
_STATUS_RE = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s|$)")
_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DROPPED_HEADERS = frozenset({"set-cookie", "set-cookie2"})  # session noise; never stored


@dataclass
class HttpResponse:
    status: int | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    error: str | None = None


@dataclass
class HeaderFetch:
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None


def host_header(host: str, port: int) -> str:
    ip = parse_ip(host)
    name = f"[{ip}]" if ip is not None and ip.version == 6 else host
    return name if port == 443 else f"{name}:{port}"


def _recv(sock: socket.socket, deadline: float, size: int) -> bytes:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("deadline reached")
    sock.settimeout(left)
    return sock.recv(size)


def _read_head(sock: socket.socket, deadline: float) -> tuple[bytes, bytes]:
    buf = b""
    while True:
        end = buf.find(b"\r\n\r\n")
        if end >= 0:
            return buf[:end], buf[end + 4 :]
        end = buf.find(b"\n\n")
        if end >= 0:
            return buf[:end], buf[end + 2 :]
        if len(buf) >= MAX_HEADER_BYTES:
            return buf[:MAX_HEADER_BYTES], b""
        chunk = _recv(sock, deadline, min(4096, MAX_HEADER_BYTES - len(buf)))
        if not chunk:
            return buf, b""
        buf += chunk


def _parse_head(head: bytes) -> tuple[int | None, list[tuple[str, str]]]:
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    if not lines:
        return None, []
    match = _STATUS_RE.match(lines[0])
    if not match:
        return None, []
    status = int(match.group(1))
    headers: list[tuple[str, str]] = []
    for raw in lines[1:]:
        if b":" not in raw:
            continue
        name_b, _, value_b = raw.partition(b":")
        name = name_b.decode("latin-1").strip().lower()
        if not _TOKEN_RE.match(name):
            continue
        value = _CONTROL_RE.sub("", value_b.decode("latin-1")).strip()
        headers.append((name, value))
        if len(headers) >= 200:
            break
    return status, headers


def normalize_headers(headers: list[tuple[str, str]]) -> dict[str, str]:
    """Lower-case names, ≤40 distinct headers, values ≤256 chars, duplicates joined by ", "."""
    out: dict[str, str] = {}
    for name, value in headers:
        if name in _DROPPED_HEADERS:
            continue
        if name in out:
            out[name] = f"{out[name]}, {value}"[:MAX_HEADER_VALUE]
        elif len(out) < MAX_HEADERS:
            out[name] = value[:MAX_HEADER_VALUE]
    return out


def _read_body(
    sock: socket.socket,
    deadline: float,
    rest: bytes,
    headers: list[tuple[str, str]],
    max_body: int,
) -> bytes:
    lookup = {k: v for k, v in headers}
    if "chunked" in lookup.get("transfer-encoding", "").lower():
        return _read_chunked(sock, deadline, rest, max_body)
    length: int | None = None
    raw_len = lookup.get("content-length", "")
    if raw_len.isdigit():
        length = int(raw_len)
    want = max_body if length is None else min(max_body, length)
    body = rest[:want]
    while len(body) < want:
        chunk = _recv(sock, deadline, min(4096, want - len(body)))
        if not chunk:
            break
        body += chunk
    return body[:want]


def _read_chunked(sock: socket.socket, deadline: float, rest: bytes, max_body: int) -> bytes:
    buf = rest
    body = b""
    budget = max_body + MAX_HEADER_BYTES  # total wire bytes we are willing to read

    def fill(n: int) -> bool:
        nonlocal buf, budget
        while len(buf) < n and budget > 0:
            chunk = _recv(sock, deadline, min(4096, budget))
            if not chunk:
                return False
            budget -= len(chunk)
            buf += chunk
        return len(buf) >= n

    while len(body) < max_body:
        while b"\n" not in buf[:64]:
            if len(buf) >= 64 or not fill(len(buf) + 1):
                return body
        line, _, buf = buf.partition(b"\n")
        size_text = line.split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            return body
        if size <= 0:
            return body
        take = min(size, max_body - len(body))
        if not fill(take):
            body += buf[:take]
            return body
        body += buf[:take]
        if take < size:
            return body
        buf = buf[take:]
        if not fill(2):
            return body
        buf = buf[2:] if buf[:2] == b"\r\n" else buf[1:]
    return body


def http_request(
    sock: socket.socket,
    method: str,
    host: str,
    port: int,
    path: str,
    *,
    user_agent: str,
    deadline: float,
    max_body: int = 0,
    accept: str = "*/*",
) -> HttpResponse:
    """Send one request with ``Connection: close`` and read the bounded response.

    Raises ``OSError`` for transport failures; protocol oddities become ``HttpResponse.error``.
    """
    ua = _CONTROL_RE.sub("", user_agent)[:200]
    request = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: {host_header(host, port)}\r\n"
        f"User-Agent: {ua}\r\n"
        f"Accept: {accept}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", errors="replace")
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("deadline reached")
    sock.settimeout(left)
    sock.sendall(request)
    head, rest = _read_head(sock, deadline)
    if not head:
        return HttpResponse(error="empty response")
    status, headers = _parse_head(head)
    if status is None:
        return HttpResponse(error="not an HTTP response")
    body = b""
    if method != "HEAD" and max_body > 0 and status not in (204, 304) and status >= 200:
        try:
            body = _read_body(sock, deadline, rest, headers, max_body)
        except TimeoutError:
            return HttpResponse(status=status, headers=headers, body=b"", error="body timed out")
    return HttpResponse(status=status, headers=headers, body=body)


def fetch_headers(
    target: ResolvedTarget,
    host: str,
    options: ScanOptions,
    *,
    gate: ConnectionGate | None = None,
    port: int | None = None,
) -> HeaderFetch:
    """Probe #18: ``HEAD /`` over TLS without verification; never raises."""
    dest_port = target.port if port is None else port
    gate = gate or ConnectionGate(options.max_parallel)
    try:
        with gate.slot() as left:
            timeout = min(options.timeout_s, left)
            deadline = time.monotonic() + timeout
            sock = open_tcp(target, timeout, options.ip_policy, port=dest_port)
            try:
                with SocketWatchdog(sock, deadline):
                    ctx = make_unverified_context()
                    with contextlib.suppress(NotImplementedError, ssl.SSLError):
                        ctx.set_alpn_protocols(["http/1.1"])
                    sni = None if parse_ip(host) is not None else host
                    with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                        resp = http_request(
                            tls,
                            "HEAD",
                            host,
                            dest_port,
                            "/",
                            user_agent=options.user_agent,
                            deadline=deadline,
                        )
            finally:
                sock.close()
    except Exception as exc:  # every failure becomes a string; the scan goes on
        return HeaderFetch(error=f"headers: {describe_socket_error(exc)}")
    if resp.status is None:
        return HeaderFetch(error=f"headers: {resp.error or 'no response'}")
    return HeaderFetch(
        status=resp.status, headers=normalize_headers(resp.headers), error=resp.error
    )
