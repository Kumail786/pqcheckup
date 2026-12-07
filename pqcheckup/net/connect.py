"""Every outbound socket of Post-Quantum Checkup is opened here (IMPLEMENTATION_PLAN §5.1).

* :func:`open_tcp` connects to the ONE pinned address of a :class:`ResolvedTarget`. It never
  resolves names and re-checks the SSRF policy on the pinned IP (defence in depth).
  :func:`open_udp` does the same for the HTTP/3 (QUIC) probe.
* :class:`ConnectionGate` enforces the scanning policy for one endpoint: at most
  ``max_parallel`` connections at once, 50 ms between connection starts, and the endpoint time
  budget.
* :class:`SocketWatchdog` hard-stops a socket at a deadline, so a slow-drip peer can never stretch
  a probe past its timeout (``settimeout`` alone is per call, not per exchange).
* :func:`fetch_https_text` is the IP-pinned, no-redirect HTTPS GET used by the web opt-out check.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from types import TracebackType
from typing import TYPE_CHECKING

from pqcheckup.errors import BlockedAddress, PqcheckupError
from pqcheckup.models import IpPolicy, ResolvedTarget, ScanOptions
from pqcheckup.net.ipguard import forbidden_reason, parse_ip

if TYPE_CHECKING:
    from pqcheckup.net.httpget import HttpResponse

__all__ = [
    "CONNECTION_SPACING_S",
    "BudgetExceeded",
    "ConnectionGate",
    "FetchError",
    "SocketWatchdog",
    "describe_socket_error",
    "fetch_https_text",
    "make_unverified_context",
    "make_verified_context",
    "open_tcp",
    "open_udp",
]

CONNECTION_SPACING_S = 0.05  # PLAN §10: 50 ms between connection starts
MIN_USEFUL_TIMEOUT_S = 0.05


class FetchError(PqcheckupError):
    """``fetch_https_text`` could not get an HTTP response (connect, TLS or protocol failure)."""


class BudgetExceeded(Exception):
    """The endpoint time budget is spent; the caller records the probe as SKIPPED."""


def _pinned_address(
    target: ResolvedTarget, policy: IpPolicy, port: int | None
) -> tuple[socket.AddressFamily, tuple[str, int] | tuple[str, int, int, int]]:
    """Socket family and address for the pinned IP; re-checks the SSRF policy (never resolves)."""
    ip = parse_ip(target.ip)
    if ip is None:
        raise OSError(f"not an IP address: {target.ip!r}")
    if policy == IpPolicy.PUBLIC_ONLY:
        reason = forbidden_reason(ip)
        if reason is not None:
            raise BlockedAddress(target.host, str(ip), reason)
    dest_port = target.port if port is None else port
    if not 0 < dest_port < 65536:
        raise OSError(f"invalid port {dest_port}")
    if ip.version == 4:
        return socket.AF_INET, (str(ip), dest_port)
    scope = getattr(ip, "scope_id", None)
    scope_id = 0
    if scope:
        scope_id = int(scope) if scope.isdigit() else socket.if_nametoindex(scope)
    return socket.AF_INET6, (str(ip).split("%", 1)[0], dest_port, 0, scope_id)


def open_tcp(
    target: ResolvedTarget, timeout_s: float, policy: IpPolicy, *, port: int | None = None
) -> socket.socket:
    """Connect to ``target.ip`` (never a name) on ``port`` or ``target.port``.

    Raises ``BlockedAddress`` (policy), ``TimeoutError`` or another ``OSError``. The returned
    socket has ``timeout_s`` set as its per-operation timeout; the caller owns and closes it.
    """
    family, address = _pinned_address(target, policy, port)
    timeout = max(MIN_USEFUL_TIMEOUT_S, float(timeout_s))
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.connect(address)
    except BaseException:
        sock.close()
        raise
    return sock


def open_udp(
    target: ResolvedTarget, timeout_s: float, policy: IpPolicy, *, port: int | None = None
) -> socket.socket:
    """A UDP socket connected to ``target.ip`` (never a name) on ``port`` or ``target.port``.

    Used only by the HTTP/3 (QUIC) probe. "Connected" means the kernel drops datagrams from any
    other address, and an ICMP port-unreachable shows up as ``ConnectionRefusedError`` on the
    next ``recv``. Raises ``BlockedAddress`` (policy) or another ``OSError``.
    """
    family, address = _pinned_address(target, policy, port)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(max(MIN_USEFUL_TIMEOUT_S, float(timeout_s)))
        sock.connect(address)
    except BaseException:
        sock.close()
        raise
    return sock


def describe_socket_error(exc: BaseException) -> str:
    """Short, stable text for a socket/SSL exception (never includes local paths)."""
    if isinstance(exc, BlockedAddress):
        return str(exc)
    if isinstance(exc, TimeoutError | socket.timeout):
        return "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, ConnectionResetError):
        return "connection reset by peer"
    if isinstance(exc, BrokenPipeError | ConnectionAbortedError):
        return "connection closed by peer"
    if isinstance(exc, ssl.SSLError):
        reason = getattr(exc, "reason", None)
        verify = getattr(exc, "verify_message", None)
        text = verify or reason or str(exc)
        return f"TLS error: {text}"[:300]
    if isinstance(exc, OSError):
        return (exc.strerror or str(exc) or type(exc).__name__)[:300]
    return f"{type(exc).__name__}: {exc}"[:300]


class ConnectionGate:
    """Scanning-policy gate shared by all probes of ONE endpoint.

    ``with gate.slot() as time_left:`` blocks until (a) fewer than ``max_parallel`` connections
    are open and (b) at least ``spacing_s`` has passed since the previous connection start. It
    yields the seconds left in the endpoint budget and raises :class:`BudgetExceeded` when the
    budget is spent before a slot frees up.
    """

    def __init__(
        self,
        max_parallel: int = 4,
        *,
        spacing_s: float = CONNECTION_SPACING_S,
        deadline: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_parallel = max(1, int(max_parallel))
        self.spacing_s = max(0.0, spacing_s)
        self.deadline = deadline
        self._clock = clock
        self._sem = threading.BoundedSemaphore(self.max_parallel)
        self._start_lock = threading.Lock()
        self._last_start: float | None = None
        self._stats_lock = threading.Lock()
        self.starts: list[float] = []  # monotonic start times, for tests and diagnostics
        self.open_now = 0
        self.max_open_seen = 0

    def remaining(self) -> float:
        if self.deadline is None:
            return float("inf")
        return self.deadline - self._clock()

    def expired(self) -> bool:
        return self.remaining() <= MIN_USEFUL_TIMEOUT_S

    @contextmanager
    def slot(self) -> Iterator[float]:
        left = self.remaining()
        if left <= MIN_USEFUL_TIMEOUT_S:
            raise BudgetExceeded("endpoint time budget spent")
        wait = None if left == float("inf") else left
        if not self._sem.acquire(timeout=wait):
            raise BudgetExceeded("endpoint time budget spent waiting for a connection slot")
        try:
            with self._start_lock:
                now = self._clock()
                if self._last_start is not None:
                    gap = self._last_start + self.spacing_s - now
                    if gap > 0:
                        time.sleep(gap)
                        now = self._clock()
                self._last_start = now
            left = self.remaining()
            if left <= MIN_USEFUL_TIMEOUT_S:
                raise BudgetExceeded("endpoint time budget spent")
            with self._stats_lock:
                self.starts.append(now)
                self.open_now += 1
                self.max_open_seen = max(self.max_open_seen, self.open_now)
            try:
                yield left
            finally:
                with self._stats_lock:
                    self.open_now -= 1
        finally:
            self._sem.release()

    def sleep(self, seconds: float) -> None:
        """Sleep, but never past the endpoint deadline."""
        time.sleep(max(0.0, min(seconds, self.remaining())))


class SocketWatchdog:
    """Shut a socket down when ``deadline`` (``time.monotonic``) passes; a hard stop for I/O."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._fired = threading.Event()
        delay = max(0.0, deadline - time.monotonic())
        self._timer = threading.Timer(delay, self._fire)
        self._timer.daemon = True

    @property
    def fired(self) -> bool:
        return self._fired.is_set()

    def _fire(self) -> None:
        self._fired.set()
        with suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)

    def __enter__(self) -> SocketWatchdog:
        self._timer.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._timer.cancel()


def make_verified_context(ca_file: str | None = None) -> ssl.SSLContext:
    """Default verification (system trust store) plus ``ca_file`` when given.

    Hostname checking is left to the caller (``check_hostname=False``) so a name mismatch and an
    untrusted chain can be reported separately.
    """
    ctx = ssl.create_default_context()
    if ca_file:
        ctx.load_verify_locations(cafile=ca_file)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def make_unverified_context() -> ssl.SSLContext:
    """No verification and the widest protocol/cipher range, for READING certificates/headers.

    Nothing secret is sent over these connections; they only observe what the server presents.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with suppress(ValueError, ssl.SSLError):
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    with suppress(ssl.SSLError):
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    return ctx


def fetch_https(
    host: str,
    path: str,
    options: ScanOptions,
    *,
    port: int | None = None,
    max_bytes: int = 4096,
    accept: str = "text/plain",
) -> HttpResponse:
    """GET ``https://host:port<path>`` and return the raw response (status, headers, body bytes).

    * The name is resolved once under ``options.ip_policy`` and the connection is IP-pinned.
    * The certificate is verified (system store plus ``options.ca_file``) including the hostname.
    * Redirects are never followed: a 3xx is returned as-is (its ``Location`` header included).
    * At most 16 KiB of headers and ``max_bytes`` of body are read.

    Raises ``ResolutionError``, ``BlockedAddress`` or :class:`FetchError` (all ``PqcheckupError``).
    """
    from pqcheckup.net.httpget import http_request
    from pqcheckup.net.resolve import resolve

    if not path.startswith("/") or any(c in path for c in " \r\n\t") or len(path) > 2048:
        raise FetchError(f"invalid path {path!r}")
    use_port = options.tls_port if port is None else port
    timeout = options.timeout_s
    target = resolve(host, use_port, options.ip_policy, timeout)
    deadline = time.monotonic() + timeout
    try:
        sock = open_tcp(target, timeout, options.ip_policy, port=use_port)
    except BlockedAddress:
        raise
    except OSError as exc:
        raise FetchError(f"could not connect to {host}: {describe_socket_error(exc)}") from exc
    ctx = make_verified_context(options.ca_file)
    ctx.check_hostname = True
    try:
        with SocketWatchdog(sock, deadline), ctx.wrap_socket(sock, server_hostname=host) as tls:
            response = http_request(
                tls,
                "GET",
                host,
                target.port,
                path,
                user_agent=options.user_agent,
                deadline=deadline,
                max_body=max(0, max_bytes),
                accept=accept,
            )
    except (OSError, ValueError) as exc:
        raise FetchError(
            f"fetch https://{host}{path} failed: {describe_socket_error(exc)}"
        ) from exc
    finally:
        sock.close()
    return response


def fetch_https_text(
    host: str, path: str, options: ScanOptions, *, max_bytes: int = 4096
) -> tuple[int, str]:
    """GET ``https://host<path>`` on ``options.tls_port`` and return ``(status, body_text)``.

    Thin wrapper over :func:`fetch_https`: verifies the cert, pins the IP, never follows redirects,
    and decodes the body as UTF-8 with replacement characters.

    Raises ``ResolutionError``, ``BlockedAddress`` or :class:`FetchError` (all ``PqcheckupError``).
    """
    response = fetch_https(host, path, options, max_bytes=max_bytes, accept="text/plain")
    if response.status is None:
        raise FetchError(f"fetch https://{host}{path} failed: {response.error or 'no response'}")
    return response.status, response.body.decode("utf-8", errors="replace")
