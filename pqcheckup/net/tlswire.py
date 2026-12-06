"""Raw TLS ClientHello builders and ServerHello/HRR/alert parsing (IMPLEMENTATION_PLAN §5.2).

Python's ``ssl`` module cannot offer hybrid groups such as X25519MLKEM768, so PQ detection sends
hand-built ClientHellos and reads only the server's first flight (HelloRetryRequest, ServerHello
or alert). No handshake is ever completed on these connections.

``build_client_hello_tls13`` is byte-identical to ``tools/prototype_hrr_probe.client_hello`` (the
live-verified reference) when given the same random bytes. ``parse_server_response`` never raises:
anything it cannot make sense of becomes ``ProbeOutcome.MALFORMED``.
"""

from __future__ import annotations

import os
import socket
import struct
import time
from collections.abc import Callable, Mapping, Sequence

from pqcheckup import constants
from pqcheckup.models import ProbeOutcome, ProbeResult
from pqcheckup.net.ipguard import parse_ip

__all__ = [
    "LEGACY_HELLO_GROUPS",
    "MAX_RECORD_LEN",
    "TLS_VERSION_NAMES",
    "build_client_hello_legacy",
    "build_client_hello_tls13",
    "client_hello_tls13_message",
    "parse_server_hello_message",
    "parse_server_response",
    "read_server_flight",
]

Rng = Callable[[int], bytes]

CT_ALERT = 0x15
CT_HANDSHAKE = 0x16
HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
EXT_KEY_SHARE = 0x0033

TLS13 = 0x0304
TLS12 = 0x0303
TLS11 = 0x0302
TLS10 = 0x0301
TLS_VERSION_NAMES = {
    0x0300: "SSL 3.0",
    TLS10: "TLS 1.0",
    TLS11: "TLS 1.1",
    TLS12: "TLS 1.2",
    TLS13: "TLS 1.3",
}
LEGACY_HELLO_GROUPS = (0x001D, 0x0017, 0x0018)
MAX_RECORD_LEN = 16384 + 2048  # TLSCiphertext upper bound (RFC 8446 §5.2)
_MAX_PLAINTEXT = 16384


# --------------------------------------------------------------------------- builders
def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(data)) + data


def _u16_list(values: Sequence[int]) -> bytes:
    return struct.pack(">H", 2 * len(values)) + b"".join(struct.pack(">H", v) for v in values)


def _sni_ext(host: str) -> bytes | None:
    """server_name for DNS names only (RFC 6066 forbids IP literals in SNI)."""
    name = host.strip().rstrip(".")
    if not name or parse_ip(name) is not None:
        return None
    raw = name.encode("ascii")
    return _ext(EXT_SERVER_NAME, struct.pack(">HBH", len(raw) + 3, 0, len(raw)) + raw)


def _client_hello_message(body: bytes) -> bytes:
    handshake = bytes([HS_CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body
    if len(handshake) > _MAX_PLAINTEXT:
        raise ValueError("ClientHello larger than one TLS record")
    return handshake


def _wrap_handshake(body: bytes, record_version: int = TLS10) -> bytes:
    handshake = _client_hello_message(body)
    return struct.pack(">BHH", CT_HANDSHAKE, record_version, len(handshake)) + handshake


def client_hello_tls13_message(
    host: str,
    groups: Sequence[int],
    key_shares: Mapping[int, bytes] | None = None,
    *,
    rng: Rng = os.urandom,
    compat_session_id: bool = True,
    extra_extensions: Sequence[tuple[int, bytes]] = (),
) -> bytes:
    """The bare TLS 1.3 ClientHello handshake message (no record header).

    QUIC carries this message in CRYPTO frames. QUIC forbids the middlebox-compatibility session
    id (RFC 9001 §8.4), so QUIC callers pass ``compat_session_id=False``; ``extra_extensions``
    (type, data) are appended after the standard ones (ALPN, QUIC transport parameters).
    """
    shares = key_shares or {}
    entries = b"".join(
        struct.pack(">HH", g, len(shares[g])) + shares[g] for g in groups if g in shares
    )
    extensions = [
        _sni_ext(host),
        _ext(EXT_SUPPORTED_VERSIONS, b"\x02" + struct.pack(">H", TLS13)),
        _ext(EXT_SUPPORTED_GROUPS, _u16_list(groups)),
        _ext(EXT_KEY_SHARE, struct.pack(">H", len(entries)) + entries),
        _ext(EXT_SIGNATURE_ALGORITHMS, _u16_list(constants.TLS13_SIG_ALGS)),
        _ext(EXT_PSK_KEY_EXCHANGE_MODES, b"\x01\x01"),  # psk_dhe_ke
        *(_ext(ext_type, data) for ext_type, data in extra_extensions),
    ]
    exts = b"".join(e for e in extensions if e is not None)
    body = struct.pack(">H", TLS12) + rng(32)
    # 32-byte middlebox-compatibility session id over TCP; empty over QUIC.
    body += (b"\x20" + rng(32)) if compat_session_id else b"\x00"
    body += _u16_list(constants.TLS13_CIPHER_SUITES) + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    return _client_hello_message(body)


def build_client_hello_tls13(
    host: str,
    groups: Sequence[int],
    key_shares: Mapping[int, bytes] | None = None,
    *,
    rng: Rng = os.urandom,
) -> bytes:
    """TLS 1.3-only ClientHello offering ``groups``.

    ``key_shares`` maps group -> key_exchange bytes; entries are emitted in ``groups`` order and
    groups without a share are simply offered. ``None``/empty gives the empty key_share that makes
    a TLS 1.3 server answer with a HelloRetryRequest naming its chosen group.
    """
    handshake = client_hello_tls13_message(host, groups, key_shares, rng=rng)
    return struct.pack(">BHH", CT_HANDSHAKE, TLS10, len(handshake)) + handshake


def build_client_hello_legacy(host: str, version: int, *, rng: Rng = os.urandom) -> bytes:
    """Pre-TLS 1.3 ClientHello (no supported_versions) with ``legacy_version = version``."""
    if version not in (TLS10, TLS11, TLS12):
        raise ValueError(f"unsupported legacy version 0x{version:04x}")
    extensions = [
        _sni_ext(host),
        _ext(EXT_SUPPORTED_GROUPS, _u16_list(LEGACY_HELLO_GROUPS)),
        _ext(EXT_EC_POINT_FORMATS, b"\x01\x00"),  # uncompressed only
    ]
    if version == TLS12:
        extensions.append(_ext(EXT_SIGNATURE_ALGORITHMS, _u16_list(constants.TLS13_SIG_ALGS)))
    exts = b"".join(e for e in extensions if e is not None)
    body = struct.pack(">H", version) + rng(32) + b"\x00"  # empty session id
    body += _u16_list(constants.LEGACY_CIPHER_SUITES) + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    return _wrap_handshake(body)


# --------------------------------------------------------------------------- reading
def _flight_complete(buf: bytes | bytearray) -> bool:
    """True once ``buf`` holds an alert record, a complete first handshake message, or non-TLS."""
    if not buf:
        return False
    if buf[0] not in (CT_ALERT, CT_HANDSHAKE):
        return True
    if len(buf) >= 2 and buf[1] != 0x03:
        return True
    pos = 0
    handshake = bytearray()
    while pos + 5 <= len(buf):
        ctype = buf[pos]
        length = int.from_bytes(buf[pos + 3 : pos + 5], "big")
        if ctype not in (CT_ALERT, CT_HANDSHAKE) or length > MAX_RECORD_LEN:
            return True
        end = pos + 5 + length
        if end > len(buf):
            return False
        if ctype == CT_ALERT:
            return True
        handshake += buf[pos + 5 : end]
        if len(handshake) >= 4:
            msg_len = int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= 4 + msg_len:
                return True
        pos = end
    return False


def read_server_flight(sock: socket.socket, timeout_s: float, max_bytes: int = 65536) -> bytes:
    """Read records until the first complete handshake message, an alert, non-TLS data or EOF.

    Returns what was read (``b""`` on a clean close before any data). Raises ``TimeoutError`` if
    the deadline passes first, and lets ``ConnectionResetError``/``OSError`` propagate.
    """
    deadline = time.monotonic() + max(0.0, timeout_s)
    buf = bytearray()
    while not _flight_complete(buf):
        if len(buf) >= max_bytes:
            return bytes(buf[:max_bytes])
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("no complete TLS response before the deadline")
        sock.settimeout(left)
        chunk = sock.recv(min(_MAX_PLAINTEXT + 5, max_bytes - len(buf)))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


# --------------------------------------------------------------------------- parsing
class _Malformed(Exception):
    pass


class _Reader:
    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int, what: str) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise _Malformed(f"truncated {what}")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self, what: str) -> int:
        return self.take(1, what)[0]

    def u16(self, what: str) -> int:
        return int.from_bytes(self.take(2, what), "big")

    def remaining(self) -> int:
        return len(self.data) - self.pos


def _first_message(data: bytes) -> tuple[str, bytes]:
    """Return ("alert", payload) or ("handshake", first message bytes); raise _Malformed."""
    pos = 0
    handshake = bytearray()
    while True:
        if pos < len(data):
            ctype = data[pos]
            if ctype not in (CT_ALERT, CT_HANDSHAKE) or (
                pos + 1 < len(data) and data[pos + 1] != 0x03
            ):
                if pos == 0:
                    raise _Malformed("not TLS")
                raise _Malformed(f"unexpected record type 0x{ctype:02x} inside the first flight")
        if pos + 5 > len(data):
            raise _Malformed("truncated record")
        ctype = data[pos]
        length = int.from_bytes(data[pos + 3 : pos + 5], "big")
        if length > MAX_RECORD_LEN:
            raise _Malformed("record too long")
        end = pos + 5 + length
        if end > len(data):
            raise _Malformed("truncated record")
        payload = data[pos + 5 : end]
        if ctype == CT_ALERT:
            if handshake:
                raise _Malformed("alert inside a fragmented handshake message")
            return "alert", payload
        if length == 0:
            raise _Malformed("empty handshake record")
        handshake += payload
        if len(handshake) >= 4:
            msg_len = int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= 4 + msg_len:
                return "handshake", bytes(handshake[: 4 + msg_len])
        pos = end


def _parse_server_hello(message: bytes, result: ProbeResult) -> None:
    reader = _Reader(message)
    if reader.u8("handshake type") != HS_SERVER_HELLO:
        raise _Malformed(f"unexpected handshake message type {message[0]}")
    body_len = int.from_bytes(reader.take(3, "handshake length"), "big")
    body = _Reader(reader.take(body_len, "ServerHello"))
    legacy_version = body.u16("ServerHello version")
    if legacy_version >> 8 != 0x03:
        raise _Malformed(f"bad ServerHello version 0x{legacy_version:04x}")
    random = body.take(32, "ServerHello random")
    sid_len = body.u8("session id length")
    if sid_len > 32:
        raise _Malformed("session id too long")
    body.take(sid_len, "session id")
    cipher = body.u16("cipher suite")
    body.u8("compression method")
    is_hrr = random == constants.HRR_RANDOM
    selected_version: int | None = None
    selected_group: int | None = None
    share_len: int | None = None
    seen: set[int] = set()
    if body.remaining():
        ext_total = body.u16("extensions length")
        exts = _Reader(body.take(ext_total, "extensions"))
        while exts.remaining():
            ext_type = exts.u16("extension type")
            ext_data = exts.take(exts.u16("extension length"), "extension data")
            if ext_type in seen:
                raise _Malformed(f"duplicate extension {ext_type}")
            seen.add(ext_type)
            if ext_type == EXT_SUPPORTED_VERSIONS:
                if len(ext_data) != 2:
                    raise _Malformed("bad supported_versions extension")
                selected_version = int.from_bytes(ext_data, "big")
            elif ext_type == EXT_KEY_SHARE:
                ks = _Reader(ext_data)
                selected_group = ks.u16("key_share group")
                if not is_hrr:
                    share_len = ks.u16("key_share length")
                    ks.take(share_len, "key_share data")
                if ks.remaining():
                    raise _Malformed("trailing bytes in key_share")
    result.outcome = ProbeOutcome.HRR if is_hrr else ProbeOutcome.SERVER_HELLO
    result.is_hrr = is_hrr
    result.selected_version = selected_version if selected_version is not None else legacy_version
    result.selected_group = selected_group
    result.server_share_len = share_len
    result.cipher_suite = cipher
    result.downgrade_sentinel = (not is_hrr) and random[-8:] in (
        constants.DOWNGRADE_TLS12,
        constants.DOWNGRADE_TLS11,
    )
    if not is_hrr and result.selected_version != TLS13:
        result.detail = TLS_VERSION_NAMES.get(
            result.selected_version, f"version 0x{result.selected_version:04x}"
        )


def alert_name(code: int | None) -> str:
    if code is None:
        return ""
    return constants.ALERTS.get(code, f"alert {code}")


def parse_server_hello_message(message: bytes, *, name: str = "") -> ProbeResult:
    """Interpret one bare ServerHello/HelloRetryRequest handshake message (no record header).

    QUIC delivers the server's first TLS message in CRYPTO frames rather than TLS records. Never
    raises; bad input gives ``MALFORMED``.
    """
    result = ProbeResult(name=name, outcome=ProbeOutcome.MALFORMED)
    try:
        if len(message) < 4 or len(message) != 4 + int.from_bytes(message[1:4], "big"):
            raise _Malformed("truncated handshake message")
        _parse_server_hello(bytes(message), result)
    except _Malformed as exc:
        result = ProbeResult(name=name, outcome=ProbeOutcome.MALFORMED, detail=str(exc))
    except Exception as exc:  # defensive: a parser bug must never escape this module
        result = ProbeResult(
            name=name, outcome=ProbeOutcome.MALFORMED, detail=f"unparseable ({type(exc).__name__})"
        )
    return result


def parse_server_response(data: bytes, *, name: str = "") -> ProbeResult:
    """Interpret the server's first flight. Never raises; bad input gives ``MALFORMED``."""
    result = ProbeResult(name=name, outcome=ProbeOutcome.MALFORMED)
    try:
        if not data:
            result.outcome = ProbeOutcome.CLOSED
            result.detail = "connection closed without a response"
            return result
        kind, payload = _first_message(bytes(data))
        if kind == "alert":
            if len(payload) < 2:
                raise _Malformed("truncated alert")
            result.outcome = ProbeOutcome.ALERT
            result.alert = payload[1]
            result.detail = alert_name(payload[1])
            return result
        _parse_server_hello(payload, result)
    except _Malformed as exc:
        result = ProbeResult(name=name, outcome=ProbeOutcome.MALFORMED, detail=str(exc))
    except Exception as exc:  # defensive: a parser bug must never escape this module
        result = ProbeResult(
            name=name, outcome=ProbeOutcome.MALFORMED, detail=f"unparseable ({type(exc).__name__})"
        )
    return result
