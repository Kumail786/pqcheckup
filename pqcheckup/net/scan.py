"""Endpoint scan orchestration (IMPLEMENTATION_PLAN §4, §5). Owner: workstream A.

``scan_endpoint`` resolves the target once (pinning ONE address), then runs the TLS probe
sequence, the certificate fetch, the ``HEAD /`` header fetch, the HTTP/3 (QUIC) probe when the
headers advertise ``alt-svc: h3`` and (opt-in) the SSH probe. All of them share one
:class:`ConnectionGate`, so the whole endpoint never has more than ``options.max_parallel``
connections open, starts connections at least 50 ms apart, and finishes within
``options.endpoint_budget_s``.
"""

from __future__ import annotations

import contextlib
import re
import socket
import threading
import time
from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from datetime import UTC, datetime
from typing import TypeVar
from urllib.parse import urlsplit

from pqcheckup.errors import BlockedAddress, InvalidTarget, PqcheckupError, ResolutionError
from pqcheckup.models import (
    CertResult,
    EndpointResult,
    Http3Result,
    KexStatus,
    ProgressFn,
    ResolvedTarget,
    ScanOptions,
    SshResult,
    TargetSpec,
    TlsResult,
    utc_timestamp,
)
from pqcheckup.net.certs import fetch_chain
from pqcheckup.net.connect import ConnectionGate
from pqcheckup.net.fingerprint import detect_platforms
from pqcheckup.net.httpget import HeaderFetch, fetch_headers
from pqcheckup.net.ipguard import parse_ip
from pqcheckup.net.quicprobe import h3_alternatives, probe_http3
from pqcheckup.net.resolve import resolve
from pqcheckup.net.ssh import scan_ssh
from pqcheckup.net.tlsprobe import probe_tls

__all__ = ["parse_target", "scan_endpoint", "scan_endpoints"]

_T = TypeVar("_T")

MAX_TARGET_TEXT = 2048
MAX_CONCURRENT_TARGETS = 3
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_SCHEMES = {"https": 443, "http": 443, "tls": 443, "ssh": 22}


# --------------------------------------------------------------------------- targets
def _parse_port(text: str) -> int:
    if not _PORT_RE.match(text):
        raise InvalidTarget(f"invalid port {text!r}")
    port = int(text)
    if not 0 < port < 65536:
        raise InvalidTarget(f"port {port} is out of range")
    return port


def _normalize_host(raw: str, allow_ip: bool) -> str:
    host = raw.strip()
    if host.startswith("[") and host.endswith("]"):
        ip = parse_ip(host)
        if ip is None or ip.version != 6:
            raise InvalidTarget(f"invalid IPv6 literal {raw!r}")
    else:
        ip = parse_ip(host)
    if ip is None and host and all(c in "0123456789abcdefxABCDEFX." for c in host):
        # Legacy inet_aton forms ("2130706433", "0x7f.1", "127.1") are IPv4 literals too.
        try:
            ip = parse_ip(socket.inet_ntoa(socket.inet_aton(host)))
        except OSError:
            ip = None
    if ip is not None:
        if getattr(ip, "scope_id", None):
            raise InvalidTarget("scoped IPv6 addresses are not supported")
        if not allow_ip:
            raise InvalidTarget("IP addresses are not accepted here; enter a domain name")
        return str(ip)
    host = host.rstrip(".")
    if not host:
        raise InvalidTarget("empty host name")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidTarget(f"invalid host name {raw!r}") from exc
    if len(ascii_host) > 253:
        raise InvalidTarget("host name is longer than 253 characters")
    labels = ascii_host.split(".")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise InvalidTarget(f"invalid host name {raw!r}")
    if len(labels) > 1 and labels[-1].isdigit():
        raise InvalidTarget(f"invalid host name {raw!r} (numeric top-level label)")
    return ascii_host


def parse_target(text: str, *, default_port: int = 443, allow_ip: bool = True) -> TargetSpec:
    """Accept ``host``, ``host:port`` or a URL; return an IDNA lower-case ``TargetSpec``.

    Raises ``pqcheckup.errors.InvalidTarget``.
    """
    if not isinstance(text, str):
        raise InvalidTarget("target must be text")
    raw = text.strip()
    if not raw:
        raise InvalidTarget("empty target")
    if len(raw) > MAX_TARGET_TEXT:
        raise InvalidTarget("target is too long")
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in raw):
        raise InvalidTarget("target contains spaces or control characters")
    if not 0 < default_port < 65536:
        raise InvalidTarget(f"invalid default port {default_port}")

    if "://" in raw:
        try:
            parts = urlsplit(raw)
            scheme = parts.scheme.lower()
            if scheme not in _SCHEMES:
                raise InvalidTarget(f"unsupported URL scheme {parts.scheme!r}")
            if parts.username is not None or parts.password is not None:
                raise InvalidTarget("URLs with credentials are not accepted")
            netloc = parts.netloc
            explicit_port = parts.port
        except ValueError as exc:
            raise InvalidTarget(f"invalid URL: {exc}") from exc
        hostpart = netloc.rsplit("@", 1)[-1]
        if hostpart.startswith("["):
            hostpart = hostpart[: hostpart.index("]") + 1] if "]" in hostpart else hostpart
        elif ":" in hostpart:
            hostpart = hostpart.rsplit(":", 1)[0]
        port = explicit_port or (default_port if scheme in ("https", "http", "tls") else 22)
        return TargetSpec(_normalize_host(hostpart, allow_ip), port)

    hostport = re.split(r"[/?#]", raw, maxsplit=1)[0]
    if "@" in hostport:
        raise InvalidTarget("targets with credentials are not accepted")
    port = default_port
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            raise InvalidTarget("unterminated IPv6 literal")
        host, rest = hostport[: end + 1], hostport[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise InvalidTarget(f"invalid target {raw!r}")
            port = _parse_port(rest[1:])
    elif hostport.count(":") == 1:
        host, port_text = hostport.split(":")
        port = _parse_port(port_text)
    elif hostport.count(":") > 1:
        host = hostport  # bare IPv6 literal
    else:
        host = hostport
    return TargetSpec(_normalize_host(host, allow_ip), port)


# --------------------------------------------------------------------------- one endpoint
class _Progress:
    """Thread-safe wrapper: progress callbacks may come from several probe threads."""

    def __init__(self, host: str, callback: ProgressFn | None) -> None:
        self._host = host
        self._callback = callback
        self._lock = threading.Lock()

    def __call__(self, message: str) -> None:
        if self._callback is None:
            return
        # A broken callback must never break a scan.
        with self._lock, contextlib.suppress(Exception):
            self._callback(f"{self._host}: {message}")


def _elapsed_ms(start: float) -> int:
    return max(0, int((time.monotonic() - start) * 1000))


def _headers_then_http3(
    target: ResolvedTarget,
    host: str,
    options: ScanOptions,
    gate: ConnectionGate,
    say: ProgressFn,
) -> tuple[HeaderFetch, Http3Result | None]:
    """``HEAD /``; then, if the answer advertises ``alt-svc: h3``, the HTTP/3 probe.

    The HTTP/3 result is informational and never fatal: any failure becomes an
    :class:`Http3Result` with ``error`` set ("could not test HTTP/3").
    """
    headers = fetch_headers(target, host, options, gate=gate)
    alt_svc = headers.headers.get("alt-svc", "")
    if not options.http3_probe or not h3_alternatives(alt_svc):
        return headers, None
    say("http/3")
    try:
        return headers, probe_http3(target, alt_svc, options, gate=gate)
    except Exception as exc:  # defensive: HTTP/3 must never break the scan
        port = h3_alternatives(alt_svc)[0][1]
        return headers, Http3Result(port=port, error=f"internal error ({type(exc).__name__})")


def scan_endpoint(
    spec: TargetSpec, options: ScanOptions, progress: ProgressFn | None = None
) -> EndpointResult:
    """Run the §5.3 probe sequence against one target. Never raises on network errors
    (they are recorded in ``EndpointResult.error`` / ``TlsResult.errors``)."""
    start = time.monotonic()
    scanned_at = utc_timestamp(datetime.now(UTC))
    deadline = start + max(0.5, options.endpoint_budget_s)
    say = _Progress(f"{spec.host}:{spec.port}", progress)

    def failed(message: str, target: ResolvedTarget | None = None) -> EndpointResult:
        return EndpointResult(
            host=spec.host,
            port=spec.port,
            ip=target.ip if target else None,
            resolved_ips=list(target.all_ips) if target else [],
            scanned_at=scanned_at,
            duration_ms=_elapsed_ms(start),
            error=message,
        )

    say("resolving")
    try:
        target = resolve(
            spec.host, spec.port, options.ip_policy, min(options.timeout_s, deadline - start)
        )
    except (ResolutionError, BlockedAddress) as exc:
        return failed(str(exc))
    except PqcheckupError as exc:
        return failed(str(exc))
    except Exception as exc:
        return failed(f"could not resolve {spec.host}: {type(exc).__name__}")

    gate = ConnectionGate(options.max_parallel, deadline=deadline)
    tls: TlsResult | None = None
    cert: CertResult | None = None
    headers = HeaderFetch()
    http3: Http3Result | None = None
    ssh: SshResult | None = None
    errors: list[str] = []
    pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="pqcheckup-endpoint")
    try:
        tls_future: Future[TlsResult] = pool.submit(
            probe_tls, target, options, gate=gate, progress=say
        )
        say("certificate and headers")
        cert_future: Future[CertResult] = pool.submit(
            fetch_chain, target, spec.host, options, gate=gate
        )
        header_future: Future[tuple[HeaderFetch, Http3Result | None]] = pool.submit(
            _headers_then_http3, target, spec.host, options, gate, say
        )
        ssh_future: Future[SshResult] | None = None
        if options.ssh:
            say("ssh")
            ssh_future = pool.submit(scan_ssh, target, options, gate=gate)
        futures: list[Future[object]] = [tls_future, cert_future, header_future]  # type: ignore[list-item]
        if ssh_future is not None:
            futures.append(ssh_future)  # type: ignore[arg-type]
        # Every socket op is bounded by the gate deadline; the grace covers thread scheduling.
        wait(futures, timeout=max(0.0, deadline - time.monotonic()) + 5.0)
        tls = _result_or_error(tls_future, "tls", errors)
        cert = _result_or_error(cert_future, "certificate", errors)
        fetched = _result_or_error(header_future, "headers", errors)
        if fetched is not None:
            headers, http3 = fetched
        if ssh_future is not None:
            ssh = _result_or_error(ssh_future, "ssh", errors)
            if ssh is None:
                ssh = SshResult(reachable=False, port=options.ssh_port, error=errors[-1])
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if headers.error and headers.status is None:
        errors.append(headers.error)
    platforms = []
    try:
        platforms = detect_platforms(headers.headers, cert, ssh)
    except Exception as exc:  # knowledge-file problems are reported, not fatal
        errors.append(f"fingerprints: {exc}")

    error: str | None = None
    if tls is not None and tls.kex_status == KexStatus.UNREACHABLE:
        error = tls.errors[0] if tls.errors else f"could not connect to {target.ip}:{spec.port}"
    elif tls is None:
        error = next((e for e in errors if e.startswith("tls")), "tls probe failed")
    say("done")
    return EndpointResult(
        host=spec.host,
        port=spec.port,
        ip=target.ip,
        resolved_ips=list(target.all_ips),
        tls=tls,
        cert=cert,
        ssh=ssh,
        http3=http3,
        http_status=headers.status,
        http_headers=dict(headers.headers),
        platforms=platforms,
        scanned_at=scanned_at,
        duration_ms=_elapsed_ms(start),
        error=error,
    )


def _result_or_error(future: Future[_T], label: str, errors: list[str]) -> _T | None:
    if not future.done():
        errors.append(f"{label}: did not finish within the endpoint time budget")
        future.cancel()
        return None
    try:
        return future.result()
    except Exception as exc:  # defensive: unexpected bug inside a probe
        errors.append(f"{label}: internal error ({type(exc).__name__}: {exc})"[:300])
        return None


# --------------------------------------------------------------------------- many endpoints
def scan_endpoints(
    specs: Sequence[TargetSpec], options: ScanOptions, progress: ProgressFn | None = None
) -> list[EndpointResult]:
    """Scan several targets, results in input order.

    Up to three targets run at the same time (each still limited to ``max_parallel``
    connections); scans of the same host never overlap.
    """
    specs = list(specs)
    if not specs:
        return []
    results: list[EndpointResult | None] = [None] * len(specs)
    host_locks: dict[str, threading.Lock] = {s.host: threading.Lock() for s in specs}

    def run(index: int) -> None:
        spec = specs[index]
        with host_locks[spec.host]:
            try:
                results[index] = scan_endpoint(spec, options, progress)
            except Exception as exc:  # scan_endpoint should never raise; keep the batch going
                results[index] = EndpointResult(
                    host=spec.host,
                    port=spec.port,
                    scanned_at=utc_timestamp(datetime.now(UTC)),
                    duration_ms=0,
                    error=f"internal error: {type(exc).__name__}: {exc}"[:300],
                )

    workers = min(MAX_CONCURRENT_TARGETS, len(specs))
    if workers == 1:
        for i in range(len(specs)):
            run(i)
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="pqcheckup-scan") as pool:
            list(pool.map(run, range(len(specs))))
    return [r for r in results if r is not None]
