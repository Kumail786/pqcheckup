"""Scripted fake TLS server for probe-sequence tests (IMPLEMENTATION_PLAN §9, row "tlsprobe, fake").

It parses each ClientHello and answers with exactly one first flight, following a
:class:`Behavior`:

* TLS 1.3 hellos: HelloRetryRequest for a supported group without a key share, ServerHello (with a
  correctly sized share) when the client sent a share for the chosen group, or an alert.
* Legacy hellos (no supported_versions): ServerHello at the offered version (with the RFC 8446
  downgrade sentinel when the server "also speaks TLS 1.3"), or an alert.
* Failure modes: TCP RST for hellos offering chosen groups, silence for big hellos, raw bytes.

It is plain sockets + threads, bound to 127.0.0.1, and records every connection for assertions.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from types import TracebackType

from pqcheckup import constants
from pqcheckup.models import ResolvedTarget

TLS13 = 0x0304
SHARE_LEN = {
    0x11EC: 1120,
    0x11EB: 1153,
    0x11ED: 1665,
    0x001D: 32,
    0x0017: 65,
    0x0018: 97,
    0x6399: 1120,
}


@dataclass(frozen=True)
class Behavior:
    tls13_groups: frozenset[int] = frozenset({0x001D, 0x0017, 0x11EC})
    server_preference: tuple[int, ...] | None = None  # None: follow the client's order
    tls13: bool = True
    no_tls13_alert: int = 70
    group_reject_alert: int = 40
    legacy_versions: frozenset[int] = frozenset({0x0303})
    legacy_reject_alert: int = 70
    rst_on_groups: frozenset[int] = frozenset()  # RST if the hello offers any of these
    silent_over: int | None = None  # no answer when the ClientHello record exceeds N bytes
    silent_always: bool = False
    close_without_reply: bool = False
    raw_reply: bytes | None = None


@dataclass
class Hello:
    record_len: int
    legacy_version: int
    versions: list[int]
    groups: list[int]
    key_shares: dict[int, int]  # group -> share length
    sni: str | None


@dataclass
class ConnRecord:
    accepted_at: float
    hello: Hello | None = None
    reply: str = ""


@dataclass
class _State:
    lock: threading.Lock = field(default_factory=threading.Lock)
    records: list[ConnRecord] = field(default_factory=list)
    active: int = 0
    max_active: int = 0


def parse_client_hello(record: bytes) -> Hello:
    """Parse one ClientHello record (raises on malformed input; tests only)."""
    assert record[0] == 0x16
    hs = record[5:]
    assert hs[0] == 0x01
    body = hs[4 : 4 + int.from_bytes(hs[1:4], "big")]
    p = 0
    legacy_version = int.from_bytes(body[p : p + 2], "big")
    p += 2 + 32
    p += 1 + body[p]
    p += 2 + int.from_bytes(body[p : p + 2], "big")
    p += 1 + body[p]
    ext_end = p + 2 + int.from_bytes(body[p : p + 2], "big")
    p += 2
    versions: list[int] = []
    groups: list[int] = []
    shares: dict[int, int] = {}
    sni: str | None = None
    while p < ext_end:
        t, n = struct.unpack(">HH", body[p : p + 4])
        data = body[p + 4 : p + 4 + n]
        p += 4 + n
        if t == 0x002B:
            versions = [int.from_bytes(data[1 + i : 3 + i], "big") for i in range(0, data[0], 2)]
        elif t == 0x000A:
            count = int.from_bytes(data[:2], "big")
            groups = [int.from_bytes(data[2 + i : 4 + i], "big") for i in range(0, count, 2)]
        elif t == 0x0033:
            q, end = 2, 2 + int.from_bytes(data[:2], "big")
            while q < end:
                g, ln = struct.unpack(">HH", data[q : q + 4])
                shares[g] = ln
                q += 4 + ln
        elif t == 0x0000:
            sni = data[5:].decode("ascii")
    return Hello(len(record), legacy_version, versions, groups, shares, sni)


def _record(content_type: int, payload: bytes) -> bytes:
    return struct.pack(">BHH", content_type, 0x0303, len(payload)) + payload


def alert(description: int) -> bytes:
    return _record(0x15, bytes([2, description]))


def server_hello(
    version: int, random: bytes, cipher: int, extensions: list[tuple[int, bytes]]
) -> bytes:
    exts = b"".join(struct.pack(">HH", t, len(d)) + d for t, d in extensions)
    body = struct.pack(">H", version) + random + b"\x20" + os.urandom(32)
    body += struct.pack(">HB", cipher, 0)
    if extensions:
        body += struct.pack(">H", len(exts)) + exts
    return _record(0x16, b"\x02" + len(body).to_bytes(3, "big") + body)


def hrr(group: int) -> bytes:
    return server_hello(
        0x0303,
        constants.HRR_RANDOM,
        0x1301,
        [(0x002B, struct.pack(">H", TLS13)), (0x0033, struct.pack(">H", group))],
    )


def server_hello_13(group: int, share_len: int) -> bytes:
    share = struct.pack(">HH", group, share_len) + os.urandom(share_len)
    return server_hello(
        0x0303, os.urandom(32), 0x1301, [(0x002B, struct.pack(">H", TLS13)), (0x0033, share)]
    )


def server_hello_legacy(version: int, *, sentinel: bool) -> bytes:
    random = os.urandom(24)
    if sentinel:
        random += constants.DOWNGRADE_TLS12 if version == 0x0303 else constants.DOWNGRADE_TLS11
    else:
        random += os.urandom(8)
    cipher = 0xC02F if version == 0x0303 else 0xC013
    return server_hello(version, random, cipher, [])


class FakeTlsServer:
    """``with FakeTlsServer(Behavior(...)) as srv: probe_tls(srv.target(), opts)``."""

    def __init__(self, behavior: Behavior, *, host: str = "fake.test") -> None:
        self.behavior = behavior
        self.host = host
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(64)
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._state = _State()
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

    # ------------------------------------------------------------------ lifecycle
    def __enter__(self) -> FakeTlsServer:
        self._accept_thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._stop.set()
        self._accept_thread.join(timeout=2)
        self._sock.close()
        for t in self._threads:
            t.join(timeout=2)

    def target(self) -> ResolvedTarget:
        return ResolvedTarget(self.host, "127.0.0.1", self.port, ("127.0.0.1",))

    @property
    def records(self) -> list[ConnRecord]:
        with self._state.lock:
            return list(self._state.records)

    @property
    def max_active(self) -> int:
        return self._state.max_active

    # ------------------------------------------------------------------ serving
    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            record = ConnRecord(accepted_at=time.monotonic())
            with self._state.lock:
                self._state.records.append(record)
                self._state.active += 1
                self._state.max_active = max(self._state.max_active, self._state.active)
            t = threading.Thread(target=self._serve, args=(conn, record), daemon=True)
            self._threads.append(t)
            t.start()

    def _read_hello(self, conn: socket.socket) -> bytes | None:
        buf = b""
        conn.settimeout(5)
        while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], "big"):
            chunk = conn.recv(65536)
            if not chunk:
                return None
            buf += chunk
            if len(buf) > 70000:
                return None
        return buf

    def _hold(self, conn: socket.socket) -> None:
        """Keep the connection open, unanswered, until the client gives up or we stop."""
        conn.settimeout(0.2)
        while not self._stop.is_set():
            try:
                if not conn.recv(4096):
                    return
            except TimeoutError:
                continue
            except OSError:
                return

    def _serve(self, conn: socket.socket, record: ConnRecord) -> None:
        try:
            raw = self._read_hello(conn)
            if raw is None:
                record.reply = "no-hello"
                return
            hello = parse_client_hello(raw)
            record.hello = hello
            reply = self._decide(hello)
            record.reply = reply[0]
            if reply[0] == "rst":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            if reply[0] == "silent":
                self._hold(conn)
                return
            if reply[0] == "close":
                return
            conn.sendall(reply[1])
            self._hold(conn)
        except OSError:
            pass
        finally:
            conn.close()
            with self._state.lock:
                self._state.active -= 1

    def _decide(self, hello: Hello) -> tuple[str, bytes]:
        b = self.behavior
        if b.raw_reply is not None:
            return "raw", b.raw_reply
        if b.silent_always or (b.silent_over is not None and hello.record_len > b.silent_over):
            return "silent", b""
        if b.close_without_reply:
            return "close", b""
        if set(hello.groups) & b.rst_on_groups:
            return "rst", b""
        if TLS13 in hello.versions:
            if not b.tls13:
                return f"alert{b.no_tls13_alert}", alert(b.no_tls13_alert)
            offered = [g for g in hello.groups if g in b.tls13_groups]
            if not offered:
                return f"alert{b.group_reject_alert}", alert(b.group_reject_alert)
            if b.server_preference is not None:
                ranked = [g for g in b.server_preference if g in offered] or offered
                chosen = ranked[0]
            else:
                chosen = offered[0]
            if chosen in hello.key_shares:
                return f"sh:{chosen:#06x}", server_hello_13(chosen, SHARE_LEN.get(chosen, 32))
            return f"hrr:{chosen:#06x}", hrr(chosen)
        version = hello.legacy_version
        if version in b.legacy_versions:
            return f"sh-legacy:{version:#06x}", server_hello_legacy(version, sentinel=b.tls13)
        return f"alert{b.legacy_reject_alert}", alert(b.legacy_reject_alert)


PQ_STANDARD = frozenset(c for c, (_, k) in constants.TLS_GROUPS.items() if k == "pq_standard")
ALL_PQ = frozenset(constants.PQ_PROBE_GROUPS)
