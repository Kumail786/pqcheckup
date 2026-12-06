"""SSRF guard, IP pinning, open_tcp, and the HTTP helpers (IMPLEMENTATION_PLAN §5.1, §9)."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from pqcheckup.errors import BlockedAddress, PqcheckupError, ResolutionError
from pqcheckup.models import IpPolicy, ResolvedTarget, ScanOptions
from pqcheckup.net import resolve as resolve_mod
from pqcheckup.net.connect import ConnectionGate, FetchError, fetch_https_text, open_tcp
from pqcheckup.net.httpget import fetch_headers, normalize_headers
from pqcheckup.net.ipguard import forbidden_reason, parse_ip
from pqcheckup.net.resolve import resolve
from tests.helpers import pki

BLOCKED = [
    ("127.0.0.1", "loopback"),
    ("10.1.2.3", "private"),
    ("172.16.0.1", "private"),
    ("192.168.1.1", "private"),
    ("169.254.169.254", "cloud metadata"),
    ("100.64.0.1", "carrier-grade NAT"),
    ("0.0.0.0", "unspecified"),  # noqa: S104 - an address under test, not a bind
    ("224.0.0.1", "multicast"),
    ("240.0.0.1", "reserved"),
    ("198.18.0.1", "benchmarking"),
    ("168.63.129.16", "cloud metadata"),
    ("::1", "loopback"),
    ("fe80::1", "link-local"),
    ("fc00::1", "unique-local"),
    ("fd00:ec2::254", "cloud metadata"),
    ("ff02::1", "multicast"),
    ("::ffff:127.0.0.1", "ipv4-mapped"),
    ("64:ff9b::7f00:1", "nat64"),
    ("2002:7f00:1::", "6to4"),
    ("2001:0::1", "teredo"),
    # extras beyond the plan's table
    ("169.254.1.1", "link-local"),
    ("192.0.0.8", "IETF protocol assignment"),
    ("255.255.255.255", "broadcast"),
    ("192.0.2.10", "private"),  # TEST-NET-1 (documentation)
    ("2001:db8::1", "private"),  # documentation prefix
    ("::", "unspecified"),
]
ALLOWED = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "140.82.121.4", "2a00:1450:4001:82b::200e"]


@pytest.mark.parametrize(("ip", "reason"), BLOCKED)
def test_forbidden_addresses(ip: str, reason: str) -> None:
    assert forbidden_reason(ipaddress.ip_address(ip)) == reason


@pytest.mark.parametrize("ip", ALLOWED)
def test_public_addresses_allowed(ip: str) -> None:
    assert forbidden_reason(ipaddress.ip_address(ip)) is None


def test_parse_ip() -> None:
    assert str(parse_ip("[2001:db8::1]")) == "2001:db8::1"
    assert parse_ip("example.com") is None
    assert parse_ip("1.2.3") is None


# --------------------------------------------------------------------------- resolve
def _fake_getaddrinfo(addresses: list[str]) -> Callable[..., list[tuple[object, ...]]]:
    def fake(host: str, port: int, *args: object, **kwargs: object) -> list[tuple[object, ...]]:
        out: list[tuple[object, ...]] = []
        for addr in addresses:
            if ":" in addr:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (addr, port, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port)))
        return out

    return fake


def test_mixed_public_and_private_resolution_is_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        resolve_mod.socket, "getaddrinfo", _fake_getaddrinfo(["8.8.8.8", "10.0.0.1"])
    )
    with pytest.raises(BlockedAddress) as info:
        resolve("rebind.example", 443, IpPolicy.PUBLIC_ONLY, 2)
    assert info.value.ip == "10.0.0.1" and info.value.reason == "private"
    assert str(info.value) == "blocked: rebind.example resolves to a private address"
    # The same answer is fine when the caller allows any address (CLI default).
    pinned = resolve("rebind.example", 443, IpPolicy.ANY, 2)
    assert pinned.ip == "8.8.8.8"


def test_pin_prefers_ipv4_and_keeps_all(monkeypatch: pytest.MonkeyPatch) -> None:
    answer = ["2606:4700:4700::1111", "1.1.1.1", "1.0.0.1", "1.1.1.1"]
    monkeypatch.setattr(resolve_mod.socket, "getaddrinfo", _fake_getaddrinfo(answer))
    target = resolve("one.example", 8443, IpPolicy.PUBLIC_ONLY, 2)
    assert target == ResolvedTarget(
        "one.example", "1.1.1.1", 8443, ("2606:4700:4700::1111", "1.1.1.1", "1.0.0.1")
    )


def test_ipv6_only_pins_ipv6(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(resolve_mod.socket, "getaddrinfo", _fake_getaddrinfo(["2606:4700::1"]))
    assert resolve("v6.example", 443, IpPolicy.PUBLIC_ONLY, 2).ip == "2606:4700::1"


def test_ip_literal_is_checked_without_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_dns(*args: object, **kwargs: object) -> None:
        raise AssertionError("DNS must not be used for IP literals")

    monkeypatch.setattr(resolve_mod.socket, "getaddrinfo", no_dns)
    with pytest.raises(BlockedAddress, match="loopback"):
        resolve("127.0.0.1", 443, IpPolicy.PUBLIC_ONLY, 2)
    assert resolve("127.0.0.1", 443, IpPolicy.ANY, 2).ip == "127.0.0.1"
    assert resolve("[::1]", 443, IpPolicy.ANY, 2).ip == "::1"


def test_dns_failure_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise socket.gaierror(socket.EAI_NONAME, "nodename nor servname provided")

    monkeypatch.setattr(resolve_mod.socket, "getaddrinfo", fail)
    with pytest.raises(ResolutionError, match=r"could not resolve nope\.invalid"):
        resolve("nope.invalid", 443, IpPolicy.ANY, 2)

    def slow(*args: object, **kwargs: object) -> list[object]:
        time.sleep(3)
        return []

    monkeypatch.setattr(resolve_mod.socket, "getaddrinfo", slow)
    start = time.monotonic()
    with pytest.raises(ResolutionError, match="DNS timeout"):
        resolve("slow.example", 443, IpPolicy.ANY, 0.3)
    assert time.monotonic() - start < 1.5

    monkeypatch.setattr(resolve_mod.socket, "getaddrinfo", _fake_getaddrinfo([]))
    with pytest.raises(ResolutionError, match="no addresses"):
        resolve("empty.example", 443, IpPolicy.ANY, 1)


def test_real_localhost_blocked_under_public_only() -> None:
    with pytest.raises(BlockedAddress, match="loopback"):
        resolve("localhost", 443, IpPolicy.PUBLIC_ONLY, 5)


# --------------------------------------------------------------------------- open_tcp
@contextmanager
def _listener() -> Iterator[tuple[int, list[int]]]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.1)
    hits: list[int] = []
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            hits.append(1)
            conn.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    try:
        yield srv.getsockname()[1], hits
    finally:
        stop.set()
        t.join(timeout=1)
        srv.close()


def test_open_tcp_rechecks_policy_before_connecting() -> None:
    with _listener() as (port, hits):
        target = ResolvedTarget("sneaky.example", "127.0.0.1", port)
        with pytest.raises(BlockedAddress, match="loopback"):
            open_tcp(target, 1, IpPolicy.PUBLIC_ONLY)
        time.sleep(0.2)
        assert hits == []
        with open_tcp(target, 1, IpPolicy.ANY) as sock:
            assert sock.getpeername()[1] == port


def test_open_tcp_never_resolves_names() -> None:
    with pytest.raises(OSError, match="not an IP address"):
        open_tcp(ResolvedTarget("x", "localhost", 443), 1, IpPolicy.ANY)


def test_open_tcp_port_override_and_refusal(free_port: int) -> None:
    target = ResolvedTarget("x.example", "127.0.0.1", 443)
    with pytest.raises(ConnectionRefusedError):
        open_tcp(target, 1, IpPolicy.ANY, port=free_port)


def test_gate_spacing_and_budget() -> None:
    gate = ConnectionGate(2, deadline=time.monotonic() + 0.5)
    for _ in range(3):
        with gate.slot():
            pass
    gaps = [b - a for a, b in zip(gate.starts, gate.starts[1:], strict=False)]
    assert min(gaps) >= 0.049
    time.sleep(0.5)
    from pqcheckup.net.connect import BudgetExceeded

    with pytest.raises(BudgetExceeded), gate.slot():
        pass


# --------------------------------------------------------------------------- HTTPS helpers
class _HttpsServer:
    """Tiny threaded HTTPS server answering every request with ``responder(request)``."""

    def __init__(self, tmp: Path, responder: Callable[[bytes], bytes]) -> None:
        self.ca = pki.make_ca()
        cert, key = pki.make_cert(self.ca, "localhost", san=["localhost", "127.0.0.1"])
        (tmp / "srv.pem").write_bytes(cert + key)
        (tmp / "ca.pem").write_bytes(self.ca[0])
        self.ca_file = str(tmp / "ca.pem")
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(str(tmp / "srv.pem"))
        self.responder = responder
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.requests: list[bytes] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            try:
                conn.settimeout(2)
                with self.ctx.wrap_socket(conn, server_side=True) as tls:
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self.requests.append(data)
                    tls.sendall(self.responder(data))
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()


@pytest.fixture
def https_server(tmp_path: Path) -> Iterator[Callable[[Callable[[bytes], bytes]], _HttpsServer]]:
    servers: list[_HttpsServer] = []

    def make(responder: Callable[[bytes], bytes]) -> _HttpsServer:
        srv = _HttpsServer(tmp_path, responder)
        servers.append(srv)
        return srv

    yield make
    for srv in servers:
        srv.close()


def test_fetch_https_text_ok_and_pinned(https_server: Callable[..., _HttpsServer]) -> None:
    body = b"pqcheckup-optout: token-123\n"
    srv = https_server(
        lambda req: b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    )
    opts = ScanOptions(tls_port=srv.port, ca_file=srv.ca_file, timeout_s=3)
    status, text = fetch_https_text("localhost", "/.well-known/pqcheckup-optout.txt", opts)
    assert (status, text) == (200, body.decode())
    request = srv.requests[0].decode()
    assert request.startswith("GET /.well-known/pqcheckup-optout.txt HTTP/1.1\r\n")
    assert f"Host: localhost:{srv.port}\r\n" in request
    assert "User-Agent: pqcheckup/" in request


def test_fetch_https_text_never_follows_redirects(
    https_server: Callable[..., _HttpsServer],
) -> None:
    srv = https_server(
        lambda req: (
            b"HTTP/1.1 301 Moved\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n"
        )
    )
    opts = ScanOptions(tls_port=srv.port, ca_file=srv.ca_file, timeout_s=3)
    assert fetch_https_text("localhost", "/x", opts) == (301, "")
    assert len(srv.requests) == 1


def test_fetch_https_text_chunked_and_bounded(https_server: Callable[..., _HttpsServer]) -> None:
    chunks = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    srv = https_server(
        lambda req: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks
    )
    opts = ScanOptions(tls_port=srv.port, ca_file=srv.ca_file, timeout_s=3)
    assert fetch_https_text("localhost", "/c", opts) == (200, "hello world")
    assert fetch_https_text("localhost", "/c", opts, max_bytes=7) == (200, "hello w")
    big = https_server(lambda req: b"HTTP/1.1 200 OK\r\n\r\n" + b"A" * 100_000)
    opts_big = ScanOptions(tls_port=big.port, ca_file=big.ca_file, timeout_s=3)
    status, text = fetch_https_text("localhost", "/big", opts_big, max_bytes=4096)
    assert status == 200 and len(text) == 4096


def test_fetch_https_text_errors(https_server: Callable[..., _HttpsServer]) -> None:
    srv = https_server(lambda req: b"HTTP/1.1 200 OK\r\n\r\n")
    untrusted = ScanOptions(tls_port=srv.port, timeout_s=3)  # no ca_file: chain untrusted
    with pytest.raises(FetchError, match="certificate"):
        fetch_https_text("localhost", "/x", untrusted)
    with pytest.raises(BlockedAddress):
        fetch_https_text(
            "localhost", "/x", ScanOptions(tls_port=srv.port, ip_policy=IpPolicy.PUBLIC_ONLY)
        )
    with pytest.raises(FetchError, match="invalid path"):
        fetch_https_text("localhost", "x\r\nHost: evil", ScanOptions(tls_port=srv.port))
    assert issubclass(FetchError, PqcheckupError)


def test_fetch_headers_normalizes(https_server: Callable[..., _HttpsServer]) -> None:
    many = b"".join(b"X-H%d: v\r\n" % i for i in range(60))
    srv = https_server(
        lambda req: (
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.27.4\r\nSet-Cookie: s=secret\r\n"
            b"X-Long: " + b"z" * 1000 + b"\r\nVia: 1.1 a\r\nVia: 1.1 google\r\n" + many + b"\r\n"
        )
    )
    target = ResolvedTarget("localhost", "127.0.0.1", srv.port)
    got = fetch_headers(target, "localhost", ScanOptions(timeout_s=3))
    assert got.error is None and got.status == 200
    assert got.headers["server"] == "nginx/1.27.4"
    assert "set-cookie" not in got.headers
    assert len(got.headers["x-long"]) == 256
    assert got.headers["via"] == "1.1 a, 1.1 google"
    assert len(got.headers) == 40
    assert all(k == k.lower() for k in got.headers)
    assert srv.requests[0].startswith(b"HEAD / HTTP/1.1\r\n")


def test_fetch_headers_never_raises(free_port: int) -> None:
    target = ResolvedTarget("localhost", "127.0.0.1", free_port)
    got = fetch_headers(target, "localhost", ScanOptions(timeout_s=1))
    assert got.status is None and got.error is not None and "refused" in got.error


def test_normalize_headers_joins_duplicates() -> None:
    assert normalize_headers([("a", "1"), ("a", "2"), ("set-cookie", "x")]) == {"a": "1, 2"}
