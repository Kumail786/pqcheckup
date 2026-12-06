"""Scripted fake QUIC v1 server (UDP, 127.0.0.1) for the HTTP/3 probe tests.

It decrypts each client Initial with keys derived from the client's Destination Connection ID,
parses the ClientHello, and answers like a real server would in its first flight: a server
Initial carrying an ACK and a HelloRetryRequest (empty key_share in, chosen group out), a
CONNECTION_CLOSE with a TLS alert, a Retry, a Version Negotiation packet, garbage, or nothing.
It records every datagram for assertions. Server packets are built with the probe's own
``seal_long_header_packet``, which is pinned to the RFC 9001 Appendix A vectors elsewhere.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
from dataclasses import dataclass, field
from types import TracebackType

from pqcheckup import constants
from pqcheckup.models import ResolvedTarget
from pqcheckup.net import quicprobe as q
from tests.net.fake_tls import Hello, parse_client_hello

TLS13 = 0x0304
SERVER_CID = b"\x5e" * 8


@dataclass(frozen=True)
class QuicBehavior:
    groups: frozenset[int] = frozenset({0x001D, 0x11EC})
    server_preference: tuple[int, ...] | None = None  # None: follow the client's order
    # hello | silent | version_negotiation | garbage | transport_close | server_hello
    reply: str = "hello"
    retry: bool = False  # answer the first Initial with a Retry
    split_crypto: bool = False  # HRR in two CRYPTO frames, out of order, two datagrams
    coalesce_junk: bool = False  # Handshake + 1-RTT junk after the server Initial
    reject_alert: int = 40


@dataclass
class ClientDatagram:
    size: int
    dcid: bytes
    scid: bytes
    token: bytes
    pn: int
    hello: Hello | None = None
    client_hello: bytes = b""
    close: bool = False


@dataclass
class _State:
    lock: threading.Lock = field(default_factory=threading.Lock)
    datagrams: list[ClientDatagram] = field(default_factory=list)


# --------------------------------------------------------------------------- TLS messages
def bare_server_hello(random: bytes, extensions: list[tuple[int, bytes]]) -> bytes:
    """ServerHello / HelloRetryRequest handshake message as QUIC carries it (no record)."""
    exts = b"".join(struct.pack(">HH", t, len(d)) + d for t, d in extensions)
    body = struct.pack(">H", 0x0303) + random + b"\x00" + struct.pack(">HB", 0x1301, 0)
    body += struct.pack(">H", len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def bare_hrr(group: int) -> bytes:
    return bare_server_hello(
        constants.HRR_RANDOM,
        [(0x002B, struct.pack(">H", TLS13)), (0x0033, struct.pack(">H", group))],
    )


def bare_server_hello_13(group: int, share_len: int) -> bytes:
    share = struct.pack(">HH", group, share_len) + os.urandom(share_len)
    return bare_server_hello(os.urandom(32), [(0x002B, struct.pack(">H", TLS13)), (0x0033, share)])


def parse_bare_client_hello(message: bytes) -> Hello:
    """Reuse the TLS fake's parser by wrapping the message in a record header."""
    return parse_client_hello(b"\x16\x03\x01" + len(message).to_bytes(2, "big") + message)


def client_hello_extensions(message: bytes) -> dict[int, bytes]:
    body = message[4:]
    p = 2 + 32
    p += 1 + body[p]
    p += 2 + int.from_bytes(body[p : p + 2], "big")
    p += 1 + body[p]
    end = p + 2 + int.from_bytes(body[p : p + 2], "big")
    p += 2
    out: dict[int, bytes] = {}
    while p < end:
        t, n = struct.unpack(">HH", body[p : p + 4])
        out[t] = body[p + 4 : p + 4 + n]
        p += 4 + n
    return out


def legacy_session_id(message: bytes) -> bytes:
    body = message[4:]
    sid_len = body[34]
    return body[35 : 35 + sid_len]


def transport_params(data: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    p = 0
    while p < len(data):
        pid, p = q.decode_varint(data, p)
        n, p = q.decode_varint(data, p)
        out[pid] = data[p : p + n]
        p += n
    return out


# --------------------------------------------------------------------------- QUIC packets
def server_initial(
    odcid: bytes,
    client_scid: bytes,
    server_cid: bytes,
    frames: bytes,
    *,
    pn: int = 0,
    keys: q.PacketKeys | None = None,
) -> bytes:
    """A protected server Initial packet (keys from the client's original DCID)."""
    server_keys = keys or q.initial_keys(odcid)[1]
    if len(frames) < 20:
        frames += bytes(20 - len(frames))  # PADDING so the header-protection sample exists
    header = q.build_long_header(
        q.PACKET_INITIAL, client_scid, server_cid, payload_len=len(frames), pn=pn
    )
    return q.seal_long_header_packet(server_keys, header, q.PN_LEN, frames)


def ack_frame(largest: int) -> bytes:
    return bytes([q.FRAME_ACK]) + q.encode_varint(largest) + b"\x00\x00\x00"


def close_frame(code: int, reason: bytes = b"") -> bytes:
    return q.connection_close_frame(code, 0x06, reason)


def retry_packet(odcid: bytes, client_scid: bytes, new_cid: bytes, token: bytes) -> bytes:
    body = bytes([0xF0]) + q.QUIC_V1.to_bytes(4, "big")
    body += bytes([len(client_scid)]) + client_scid + bytes([len(new_cid)]) + new_cid + token
    return body + q.retry_integrity_tag(odcid, body)


def version_negotiation(client_dcid: bytes, client_scid: bytes, versions: list[int]) -> bytes:
    out = bytes([0x80 | 0x2A]) + b"\x00\x00\x00\x00"
    out += bytes([len(client_scid)]) + client_scid + bytes([len(client_dcid)]) + client_dcid
    return out + b"".join(v.to_bytes(4, "big") for v in versions)


def junk_handshake_packet(client_scid: bytes, server_cid: bytes) -> bytes:
    body = os.urandom(60)
    head = bytes([0xE1]) + q.QUIC_V1.to_bytes(4, "big")
    head += bytes([len(client_scid)]) + client_scid + bytes([len(server_cid)]) + server_cid
    return head + q.encode_varint(len(body), 2) + body


def parse_client_initial(datagram: bytes, key_dcid: bytes | None = None) -> ClientDatagram:
    """Decrypt one client Initial (raises on anything unexpected; tests only).

    ``key_dcid`` is the DCID the Initial keys come from when the packet is addressed elsewhere
    (a client CONNECTION_CLOSE goes to the server's CID but keeps the original keys).
    """
    assert datagram[0] & 0xF0 == 0xC0, "not a long-header Initial"
    assert int.from_bytes(datagram[1:5], "big") == q.QUIC_V1
    p = 5
    dcid = datagram[p + 1 : p + 1 + datagram[p]]
    p += 1 + len(dcid)
    scid = datagram[p + 1 : p + 1 + datagram[p]]
    p += 1 + len(scid)
    token_len, p = q.decode_varint(datagram, p)
    token = datagram[p : p + token_len]
    p += token_len
    length, pn_offset = q.decode_varint(datagram, p)
    client_keys = q.initial_keys(key_dcid if key_dcid is not None else dcid)[0]
    _, pn, payload = q.open_long_header_packet(
        client_keys, datagram[: pn_offset + length], pn_offset
    )
    rec = ClientDatagram(size=len(datagram), dcid=dcid, scid=scid, token=token, pn=pn)
    f = 0
    while f < len(payload):
        ftype, f = q.decode_varint(payload, f)
        if ftype == q.FRAME_PADDING:
            continue
        if ftype == q.FRAME_CRYPTO:
            offset, f = q.decode_varint(payload, f)
            n, f = q.decode_varint(payload, f)
            assert offset == 0
            rec.client_hello = payload[f : f + n]
            rec.hello = parse_bare_client_hello(rec.client_hello)
            f += n
        elif ftype == q.FRAME_CLOSE:
            rec.close = True
            break
        else:
            raise AssertionError(f"unexpected client frame 0x{ftype:02x}")
    return rec


def _peek_cids(datagram: bytes) -> tuple[bytes, bytes]:
    dcid = datagram[6 : 6 + datagram[5]]
    p = 6 + datagram[5]
    return dcid, datagram[p + 1 : p + 1 + datagram[p]]


# --------------------------------------------------------------------------- server
class FakeQuicServer:
    """``with FakeQuicServer(QuicBehavior()) as srv: run_quic_probe(srv.target(), ...)``."""

    def __init__(self, behavior: QuicBehavior, *, port: int = 0, host: str = "fake.test") -> None:
        self.behavior = behavior
        self.host = host
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", port))
        self._sock.settimeout(0.1)
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._state = _State()
        self._retried: set[bytes] = set()
        self._key_dcid: dict[bytes, bytes] = {}  # client SCID -> DCID its Initial keys use
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def __enter__(self) -> FakeQuicServer:
        self._thread.start()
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
        self._thread.join(timeout=2)
        self._sock.close()

    def target(self) -> ResolvedTarget:
        return ResolvedTarget(self.host, "127.0.0.1", self.port, ("127.0.0.1",))

    @property
    def datagrams(self) -> list[ClientDatagram]:
        with self._state.lock:
            return list(self._state.datagrams)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
            except (TimeoutError, OSError):
                continue
            dcid, scid = _peek_cids(data)
            key_dcid = self._key_dcid.get(scid) if dcid == SERVER_CID else None
            rec = parse_client_initial(data, key_dcid)
            if rec.hello is not None:
                self._key_dcid[rec.scid] = rec.dcid
            with self._state.lock:
                self._state.datagrams.append(rec)
            for reply in self._replies(rec):
                self._sock.sendto(reply, addr)

    def _choose(self, hello: Hello) -> int | None:
        order = self.behavior.server_preference or tuple(hello.groups)
        for group in order:
            if group in hello.groups and group in self.behavior.groups:
                return group
        return None

    def _replies(self, rec: ClientDatagram) -> list[bytes]:
        b = self.behavior
        if rec.close or rec.hello is None or b.reply == "silent":
            return []
        server_cid = SERVER_CID
        if b.retry and rec.scid not in self._retried:
            self._retried.add(rec.scid)
            return [retry_packet(rec.dcid, rec.scid, b"\x7a" * 8, b"retry-token")]
        if b.reply == "version_negotiation":
            return [version_negotiation(rec.dcid, rec.scid, [0x6B3343CF, 0xFF00001D])]
        if b.reply == "garbage":
            return [b"\x01" + os.urandom(80)]
        if b.reply == "transport_close":
            frames = ack_frame(rec.pn) + close_frame(0x02, b"busy")
            return [server_initial(rec.dcid, rec.scid, server_cid, frames)]
        group = self._choose(rec.hello)
        if group is None:
            frames = ack_frame(rec.pn) + close_frame(q.CRYPTO_ERROR_BASE + b.reject_alert)
            return [server_initial(rec.dcid, rec.scid, server_cid, frames)]
        message = bare_server_hello_13(group, 32) if b.reply == "server_hello" else bare_hrr(group)
        if b.split_crypto:
            cut = len(message) // 2
            second = server_initial(
                rec.dcid, rec.scid, server_cid, q.crypto_frame(cut, message[cut:]), pn=1
            )
            first = server_initial(
                rec.dcid, rec.scid, server_cid, ack_frame(rec.pn) + q.crypto_frame(0, message[:cut])
            )
            return [second, first]  # out of order on purpose
        packet = server_initial(
            rec.dcid, rec.scid, server_cid, ack_frame(rec.pn) + q.crypto_frame(0, message)
        )
        if b.coalesce_junk:
            packet += junk_handshake_packet(rec.scid, server_cid)
            packet += bytes([0x40]) + rec.scid + os.urandom(40)  # 1-RTT (short header) junk
        return [packet]
