"""HTTP/3 (QUIC version 1) key-exchange probe (RFC 9000, RFC 9001, RFC 9114).

Browsers that see ``alt-svc: h3=":443"`` may switch to HTTP/3, which runs TLS 1.3 inside QUIC over
UDP. A site can give those browsers post-quantum key exchange while its TCP connection has none
(seen on 6 Dec 2026: a bank's www host behind Cloudflare had no TLS 1.3 over TCP, Chrome got
X25519MLKEM768 over HTTP/3), so HTTP/3 is tested separately. The grade never uses this result
(PLAN §6).

What one probe sends: one QUIC v1 Initial packet in a 1,200-byte UDP datagram, carrying a TLS 1.3
ClientHello with ALPN ``h3``, QUIC transport parameters and an EMPTY key_share: the same
HelloRetryRequest trick as the TCP probes. The server's Initial packets are protected only with
keys derived from our own random connection ID (RFC 9001 §5.2), so its HelloRetryRequest,
ServerHello or CONNECTION_CLOSE can be read. Handshake-level packets are skipped. Once the answer
is in, one CONNECTION_CLOSE lets the server drop its state. No handshake is completed and no
HTTP request is sent. Version Negotiation and Retry (resent once, with the token) are handled.

Only ``cryptography`` (AES-128-GCM, one-block AES-ECB) and the standard library are used.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import struct
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqcheckup import constants
from pqcheckup.errors import BlockedAddress
from pqcheckup.models import (
    Http3Result,
    KexStatus,
    ProbeOutcome,
    ProbeResult,
    ResolvedTarget,
    ScanOptions,
    group_kind,
    group_name,
)
from pqcheckup.net.connect import BudgetExceeded, ConnectionGate, describe_socket_error, open_udp
from pqcheckup.net.tlswire import alert_name, client_hello_tls13_message, parse_server_hello_message

__all__ = [
    "H3_PQ_GROUPS",
    "H3_PREFERENCE_GROUPS",
    "H3_TIMEOUT_S",
    "MIN_CLIENT_DATAGRAM",
    "QUIC_V1",
    "PacketKeys",
    "QuicSession",
    "build_long_header",
    "classify_http3",
    "decode_varint",
    "encode_varint",
    "h3_alternatives",
    "hkdf_expand_label",
    "hkdf_extract",
    "initial_keys",
    "open_long_header_packet",
    "pick_h3_port",
    "probe_http3",
    "retry_integrity_tag",
    "run_quic_probe",
    "seal_long_header_packet",
    "transport_parameters",
]

Rng = Callable[[int], bytes]

QUIC_V1 = 0x00000001
INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
RETRY_KEY_V1 = bytes.fromhex("be0c690b9f66575a1d766b54e368c84e")
RETRY_NONCE_V1 = bytes.fromhex("461599d35d632bf2239825bb")

MIN_CLIENT_DATAGRAM = 1200  # RFC 9000 §14.1: client datagrams with Initial packets
CID_LEN = 8
MAX_CID_LEN = 20
MAX_CRYPTO_BYTES = 64 * 1024
RECV_SIZE = 65535
AEAD_TAG_LEN = 16
SAMPLE_LEN = 16
PN_LEN = 2

H3_TIMEOUT_S = 3.0  # per QUIC probe, including retransmits
H3_RETRANSMITS = 2  # the Initial is sent at most three times
H3_PORTS = frozenset({443, 8443})  # PLAN §10; plus the TCP port being scanned
ALPN_H3 = b"h3"

# What a browser offers (X25519MLKEM768 + x25519), then standard post-quantum groups only.
H3_PREFERENCE_GROUPS: tuple[int, ...] = tuple(constants.PREFERENCE_PROBE_GROUPS)
H3_PQ_GROUPS: tuple[int, ...] = tuple(
    g for g in constants.PQ_PROBE_GROUPS if group_kind(g) == "pq_standard"
)
PREFERENCE_PROBE = "h3:preference"
PQ_PROBE = "h3:pq"

PACKET_INITIAL, PACKET_0RTT, PACKET_HANDSHAKE, PACKET_RETRY = 0, 1, 2, 3
FRAME_PADDING = 0x00
FRAME_PING = 0x01
FRAME_ACK = 0x02
FRAME_ACK_ECN = 0x03
FRAME_CRYPTO = 0x06
FRAME_CLOSE = 0x1C
FRAME_CLOSE_APP = 0x1D
EXT_ALPN = 0x0010
EXT_QUIC_TRANSPORT_PARAMETERS = 0x0039
CRYPTO_ERROR_BASE = 0x0100

TRANSPORT_ERRORS = {
    0x00: "NO_ERROR",
    0x01: "INTERNAL_ERROR",
    0x02: "CONNECTION_REFUSED",
    0x03: "FLOW_CONTROL_ERROR",
    0x04: "STREAM_LIMIT_ERROR",
    0x05: "STREAM_STATE_ERROR",
    0x06: "FINAL_SIZE_ERROR",
    0x07: "FRAME_ENCODING_ERROR",
    0x08: "TRANSPORT_PARAMETER_ERROR",
    0x09: "CONNECTION_ID_LIMIT_ERROR",
    0x0A: "PROTOCOL_VIOLATION",
    0x0B: "INVALID_TOKEN",
    0x0C: "APPLICATION_ERROR",
    0x0D: "CRYPTO_BUFFER_EXCEEDED",
    0x0E: "KEY_UPDATE_ERROR",
    0x0F: "AEAD_LIMIT_REACHED",
    0x10: "NO_VIABLE_PATH",
}


class _Malformed(Exception):
    pass


# --------------------------------------------------------------------------- varints
def encode_varint(value: int, length: int | None = None) -> bytes:
    """QUIC variable-length integer (RFC 9000 §16); ``length`` forces 1, 2, 4 or 8 bytes."""
    if value < 0 or value >= 1 << 62:
        raise ValueError(f"varint out of range: {value}")
    if length is None:
        length = 1 if value < 1 << 6 else 2 if value < 1 << 14 else 4 if value < 1 << 30 else 8
    prefix = {1: 0x00, 2: 0x40, 4: 0x80, 8: 0xC0}.get(length)
    if prefix is None or value >= 1 << (8 * length - 2):
        raise ValueError(f"{value} does not fit a {length}-byte varint")
    out = bytearray(value.to_bytes(length, "big"))
    out[0] |= prefix
    return bytes(out)


def decode_varint(data: bytes, pos: int) -> tuple[int, int]:
    """Return ``(value, next_pos)``; raise ``_Malformed`` when truncated."""
    if pos >= len(data):
        raise _Malformed("truncated varint")
    length = 1 << (data[pos] >> 6)
    if pos + length > len(data):
        raise _Malformed("truncated varint")
    value = data[pos] & 0x3F
    for b in data[pos + 1 : pos + length]:
        value = (value << 8) | b
    return value, pos + length


# --------------------------------------------------------------------------- keys
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret: bytes, label: str, length: int, context: bytes = b"") -> bytes:
    """TLS 1.3 HKDF-Expand-Label with SHA-256 (RFC 8446 §7.1)."""
    full = b"tls13 " + label.encode("ascii")
    info = struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


@dataclass(frozen=True)
class PacketKeys:
    key: bytes  # AES-128-GCM key
    iv: bytes
    hp: bytes  # header-protection key

    @classmethod
    def from_secret(cls, secret: bytes) -> PacketKeys:
        return cls(
            key=hkdf_expand_label(secret, "quic key", 16),
            iv=hkdf_expand_label(secret, "quic iv", 12),
            hp=hkdf_expand_label(secret, "quic hp", 16),
        )


def initial_secrets(dcid: bytes) -> tuple[bytes, bytes]:
    """(client secret, server secret) from the client's first DCID (RFC 9001 §5.2)."""
    initial = hkdf_extract(INITIAL_SALT_V1, dcid)
    return (
        hkdf_expand_label(initial, "client in", 32),
        hkdf_expand_label(initial, "server in", 32),
    )


def initial_keys(dcid: bytes) -> tuple[PacketKeys, PacketKeys]:
    """(client keys, server keys) protecting Initial packets."""
    client, server = initial_secrets(dcid)
    return PacketKeys.from_secret(client), PacketKeys.from_secret(server)


# --------------------------------------------------------------------------- packet protection
def _nonce(iv: bytes, pn: int) -> bytes:
    return bytes(a ^ b for a, b in zip(iv, pn.to_bytes(len(iv), "big"), strict=True))


def _hp_mask(hp_key: bytes, sample: bytes) -> bytes:
    # RFC 9001 §5.4.3 defines header protection as AES-ECB on ONE 16-byte sample; it is a mask,
    # not message encryption, so ECB is exactly what the protocol requires here.
    encryptor = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()  # noqa: S305
    return encryptor.update(sample) + encryptor.finalize()


def build_long_header(
    packet_type: int,
    dcid: bytes,
    scid: bytes,
    *,
    payload_len: int,
    pn: int,
    pn_len: int = PN_LEN,
    token: bytes = b"",
    version: int = QUIC_V1,
) -> bytes:
    """Unprotected long header ending with the packet number. ``payload_len`` excludes the tag."""
    if not 1 <= pn_len <= 4:
        raise ValueError("packet number length must be 1-4 bytes")
    first = 0xC0 | (packet_type << 4) | (pn_len - 1)
    out = bytes([first]) + version.to_bytes(4, "big")
    out += bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    if packet_type == PACKET_INITIAL:
        out += encode_varint(len(token)) + token
    out += encode_varint(pn_len + payload_len + AEAD_TAG_LEN, 2)
    return out + (pn & ((1 << (8 * pn_len)) - 1)).to_bytes(pn_len, "big")


def seal_long_header_packet(keys: PacketKeys, header: bytes, pn_len: int, payload: bytes) -> bytes:
    """Apply packet protection then header protection (RFC 9001 §5.3-5.4).

    ``header`` is the unprotected header whose last ``pn_len`` bytes are the packet number.
    """
    pn_offset = len(header) - pn_len
    pn = int.from_bytes(header[pn_offset:], "big")
    ciphertext = AESGCM(keys.key).encrypt(_nonce(keys.iv, pn), payload, header)
    sample_at = 4 - pn_len  # the sample starts 4 bytes after the packet number's first byte
    sample = ciphertext[sample_at : sample_at + SAMPLE_LEN]
    if len(sample) < SAMPLE_LEN:
        raise ValueError("payload too short for header protection")
    mask = _hp_mask(keys.hp, sample)
    out = bytearray(header)
    out[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        out[pn_offset + i] ^= mask[1 + i]
    return bytes(out) + ciphertext


def open_long_header_packet(
    keys: PacketKeys, packet: bytes, pn_offset: int
) -> tuple[bytes, int, bytes]:
    """Remove header and packet protection. Returns (header, packet number, plaintext payload).

    ``packet`` is exactly one long-header packet (its Length field already applied). Raises
    ``_Malformed`` when the packet is too short and ``InvalidTag`` when it does not decrypt.
    """
    sample_at = pn_offset + 4
    if len(packet) < sample_at + SAMPLE_LEN:
        raise _Malformed("packet too short for header protection")
    mask = _hp_mask(keys.hp, packet[sample_at : sample_at + SAMPLE_LEN])
    first = packet[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn_bytes = bytes(packet[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
    header = bytes([first]) + packet[1:pn_offset] + pn_bytes
    pn = int.from_bytes(pn_bytes, "big")  # first packets only: truncated == full number
    payload = AESGCM(keys.key).decrypt(_nonce(keys.iv, pn), packet[pn_offset + pn_len :], header)
    return header, pn, payload


def retry_integrity_tag(odcid: bytes, retry_without_tag: bytes) -> bytes:
    """Retry Integrity Tag (RFC 9001 §5.8): AES-128-GCM over the Retry pseudo-packet."""
    pseudo = bytes([len(odcid)]) + odcid + retry_without_tag
    return AESGCM(RETRY_KEY_V1).encrypt(RETRY_NONCE_V1, b"", pseudo)


# --------------------------------------------------------------------------- frames and hello
def crypto_frame(offset: int, data: bytes) -> bytes:
    return bytes([FRAME_CRYPTO]) + encode_varint(offset) + encode_varint(len(data)) + data


def connection_close_frame(error_code: int = 0, frame_type: int = 0, reason: bytes = b"") -> bytes:
    return (
        bytes([FRAME_CLOSE])
        + encode_varint(error_code)
        + encode_varint(frame_type)
        + encode_varint(len(reason))
        + reason
    )


def transport_parameters(scid: bytes) -> bytes:
    """quic_transport_parameters (RFC 9000 §18.2): modest limits plus our source CID."""

    def param(pid: int, value: bytes) -> bytes:
        return encode_varint(pid) + encode_varint(len(value)) + value

    v = encode_varint
    return b"".join(
        (
            param(0x01, v(10_000)),  # max_idle_timeout (ms)
            param(0x03, v(1472)),  # max_udp_payload_size
            param(0x04, v(1 << 20)),  # initial_max_data
            param(0x05, v(1 << 18)),  # initial_max_stream_data_bidi_local
            param(0x06, v(1 << 18)),  # initial_max_stream_data_bidi_remote
            param(0x07, v(1 << 18)),  # initial_max_stream_data_uni
            param(0x08, v(100)),  # initial_max_streams_bidi
            param(0x09, v(100)),  # initial_max_streams_uni
            param(0x0F, scid),  # initial_source_connection_id
        )
    )


def quic_client_hello(host: str, groups: Sequence[int], scid: bytes, *, rng: Rng) -> bytes:
    """TLS 1.3 ClientHello for QUIC: empty key_share, ALPN h3, no compatibility session id."""
    alpn = bytes([len(ALPN_H3)]) + ALPN_H3
    extra = [
        (EXT_ALPN, struct.pack(">H", len(alpn)) + alpn),
        (EXT_QUIC_TRANSPORT_PARAMETERS, transport_parameters(scid)),
    ]
    return client_hello_tls13_message(
        host, groups, None, rng=rng, compat_session_id=False, extra_extensions=extra
    )


# --------------------------------------------------------------------------- one connection
@dataclass
class QuicSession:
    """Client state for one QUIC connection attempt, up to the server's first TLS message.

    ``initial_datagram`` builds the next client datagram; ``feed`` digests one server datagram
    (coalesced packets included) and never raises.
    """

    host: str
    groups: tuple[int, ...]
    rng: Rng = os.urandom
    dcid: bytes | None = None  # random 8 bytes when None
    scid: bytes | None = None  # random 8 bytes when None (b"" is allowed, as in RFC 9001 A.2)
    token: bytes = b""
    next_pn: int = 0
    hello: bytes | None = None  # the server's first complete TLS handshake message
    close: tuple[int, int, str] | None = None  # (error code, frame type, reason)
    versions: list[int] | None = None  # Version Negotiation without QUIC v1
    retried: bool = False
    retry_pending: bool = False
    server_scid: bytes | None = None
    initial_packets: int = 0
    unreadable: int = 0
    skipped: int = 0
    datagrams: int = 0
    problem: str = ""
    _client_hello: bytes = field(default=b"", init=False, repr=False)
    _client_keys: PacketKeys = field(init=False, repr=False)
    _server_keys: PacketKeys = field(init=False, repr=False)
    _crypto: bytearray = field(default_factory=bytearray, init=False, repr=False)
    _pending: dict[int, bytes] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.dcid is None:
            self.dcid = self.rng(CID_LEN)
        if self.scid is None:
            self.scid = self.rng(CID_LEN)
        self._client_hello = quic_client_hello(self.host, self.groups, self.our_scid, rng=self.rng)
        self._set_keys(self.our_dcid)

    @property
    def our_dcid(self) -> bytes:
        return self.dcid or b""

    @property
    def our_scid(self) -> bytes:
        return self.scid or b""

    def _set_keys(self, dcid: bytes) -> None:
        self._client_keys, self._server_keys = initial_keys(dcid)

    @property
    def done(self) -> bool:
        return self.hello is not None or self.close is not None or self.versions is not None

    # ------------------------------------------------------------------ sending
    def _datagram(self, frames: bytes, dcid: bytes) -> bytes:
        pn = self.next_pn
        self.next_pn += 1
        # The Length field is always 2 bytes, so the header size does not depend on the payload.
        fixed = len(
            build_long_header(
                PACKET_INITIAL, dcid, self.our_scid, payload_len=0, pn=pn, token=self.token
            )
        )
        pad = max(0, MIN_CLIENT_DATAGRAM - fixed - len(frames) - AEAD_TAG_LEN)
        payload = frames + bytes(pad)  # PADDING frames are zero bytes
        header = build_long_header(
            PACKET_INITIAL, dcid, self.our_scid, payload_len=len(payload), pn=pn, token=self.token
        )
        return seal_long_header_packet(self._client_keys, header, PN_LEN, payload)

    def initial_datagram(self) -> bytes:
        """The ClientHello in an Initial packet padded to 1,200 bytes (a fresh packet number)."""
        return self._datagram(crypto_frame(0, self._client_hello), self.our_dcid)

    def close_datagram(self) -> bytes | None:
        """A polite CONNECTION_CLOSE (NO_ERROR) once the server has answered, else ``None``."""
        if self.server_scid is None or self.close is not None:
            return None
        return self._datagram(connection_close_frame(), self.server_scid)

    # ------------------------------------------------------------------ receiving
    def feed(self, datagram: bytes) -> None:
        self.datagrams += 1
        try:
            self._feed(bytes(datagram))
        except _Malformed as exc:
            self.unreadable += 1
            self.problem = str(exc)
        except Exception as exc:  # defensive: a parser bug must never escape the probe
            self.unreadable += 1
            self.problem = f"unparseable QUIC datagram ({type(exc).__name__})"

    def _feed(self, data: bytes) -> None:
        pos = 0
        while pos < len(data) and not self.done:
            first = data[pos]
            if not first & 0x80:
                if pos == 0:
                    raise _Malformed("short-header packet before the handshake")
                self.skipped += 1  # 1-RTT packet coalesced at the end; we have no keys for it
                return
            if pos + 7 > len(data):
                raise _Malformed("truncated long header")
            version = int.from_bytes(data[pos + 1 : pos + 5], "big")
            p = pos + 5
            dcid_len = data[p]
            dcid = data[p + 1 : p + 1 + dcid_len]
            p += 1 + dcid_len
            if dcid_len > MAX_CID_LEN or p >= len(data):
                raise _Malformed("bad destination connection ID")
            scid_len = data[p]
            scid = data[p + 1 : p + 1 + scid_len]
            p += 1 + scid_len
            if scid_len > MAX_CID_LEN or p > len(data):
                raise _Malformed("bad source connection ID")
            if version == 0:
                self._version_negotiation(data[p:], dcid, scid)
                return
            if version != QUIC_V1:
                raise _Malformed(f"unexpected QUIC version 0x{version:08x}")
            if dcid != self.our_scid:
                self.skipped += 1  # not for this connection
                return
            ptype = (first >> 4) & 0x03
            if ptype == PACKET_RETRY:
                self._retry(data[pos:], scid, data[p:])
                return
            if ptype == PACKET_INITIAL:
                token_len, p = decode_varint(data, p)
                p += token_len
            length, pn_offset = decode_varint(data, p)
            end = pn_offset + length
            if end > len(data) or length < 1:
                raise _Malformed("QUIC packet length runs past the datagram")
            if ptype == PACKET_INITIAL:
                self._initial(data[pos:end], pn_offset - pos, scid)
            else:
                self.skipped += 1  # Handshake / 0-RTT: other keys, not needed
            pos = end

    def _version_negotiation(self, body: bytes, dcid: bytes, scid: bytes) -> None:
        if dcid != self.our_scid or scid != self.our_dcid or len(body) % 4:
            self.skipped += 1
            return
        versions = [int.from_bytes(body[i : i + 4], "big") for i in range(0, len(body), 4)]
        if QUIC_V1 in versions or self.initial_packets:
            self.skipped += 1  # RFC 9000 §6.2: ignore a VN that lists the version we sent
            return
        self.versions = versions

    def _retry(self, packet: bytes, scid: bytes, rest: bytes) -> None:
        if self.retried or self.initial_packets or len(rest) <= AEAD_TAG_LEN:
            self.skipped += 1  # only one Retry, never after a server Initial, token required
            return
        body, tag = packet[:-AEAD_TAG_LEN], packet[-AEAD_TAG_LEN:]
        if not hmac.compare_digest(retry_integrity_tag(self.our_dcid, body), tag):
            self.unreadable += 1
            self.problem = "Retry packet failed its integrity check"
            return
        self.retried = True
        self.retry_pending = True
        self.token = rest[:-AEAD_TAG_LEN]
        self.dcid = scid
        self._set_keys(scid)  # RFC 9001 §5.2: Initial keys now come from the Retry's SCID

    def _initial(self, packet: bytes, pn_offset: int, scid: bytes) -> None:
        try:
            _, _, payload = open_long_header_packet(self._server_keys, packet, pn_offset)
        except (InvalidTag, _Malformed):
            self.unreadable += 1
            self.problem = "a server Initial packet did not decrypt"
            return
        self.initial_packets += 1
        if self.server_scid is None:
            self.server_scid = scid
        self._frames(payload)

    def _frames(self, payload: bytes) -> None:
        p = 0
        while p < len(payload):
            ftype, p = decode_varint(payload, p)
            if ftype in (FRAME_PADDING, FRAME_PING):
                continue
            if ftype in (FRAME_ACK, FRAME_ACK_ECN):
                _, p = decode_varint(payload, p)  # largest acknowledged
                _, p = decode_varint(payload, p)  # ack delay
                ranges, p = decode_varint(payload, p)
                _, p = decode_varint(payload, p)  # first range
                for _ in range(ranges * 2):
                    _, p = decode_varint(payload, p)
                if ftype == FRAME_ACK_ECN:
                    for _ in range(3):
                        _, p = decode_varint(payload, p)
            elif ftype == FRAME_CRYPTO:
                offset, p = decode_varint(payload, p)
                length, p = decode_varint(payload, p)
                if p + length > len(payload):
                    raise _Malformed("truncated CRYPTO frame")
                self._crypto_data(offset, payload[p : p + length])
                p += length
            elif ftype in (FRAME_CLOSE, FRAME_CLOSE_APP):
                code, p = decode_varint(payload, p)
                frame_type = 0
                if ftype == FRAME_CLOSE:
                    frame_type, p = decode_varint(payload, p)
                reason_len, p = decode_varint(payload, p)
                reason = payload[p : p + reason_len].decode("utf-8", errors="replace")
                self.close = (code, frame_type, "".join(c for c in reason if c.isprintable())[:120])
                return
            else:
                raise _Malformed(f"unexpected frame type 0x{ftype:02x} in a server Initial")

    def _crypto_data(self, offset: int, data: bytes) -> None:
        if offset + len(data) > MAX_CRYPTO_BYTES:
            raise _Malformed("CRYPTO data beyond 64 KiB")
        self._pending[offset] = data
        progressed = True
        while progressed:
            progressed = False
            for off in sorted(self._pending):
                chunk = self._pending[off]
                if off > len(self._crypto):
                    break
                del self._pending[off]
                new = chunk[len(self._crypto) - off :]
                if new:
                    self._crypto += new
                progressed = True
        if len(self._crypto) >= 4:
            need = 4 + int.from_bytes(self._crypto[1:4], "big")
            if len(self._crypto) >= need:
                self.hello = bytes(self._crypto[:need])

    # ------------------------------------------------------------------ result
    def result(self, name: str) -> ProbeResult:
        """Interpret what was received (caller fills timing, attempts and timeouts)."""
        offered = list(self.groups)
        if self.hello is not None:
            res = parse_server_hello_message(self.hello, name=name)
        elif self.close is not None:
            code, _, reason = self.close
            if CRYPTO_ERROR_BASE <= code < CRYPTO_ERROR_BASE + 0x100:
                alert = code - CRYPTO_ERROR_BASE
                res = ProbeResult(
                    name=name,
                    outcome=ProbeOutcome.ALERT,
                    alert=alert,
                    detail=f"CONNECTION_CLOSE with TLS alert {alert_name(alert)}",
                )
            else:
                label = TRANSPORT_ERRORS.get(code, f"error 0x{code:x}")
                text = f"the server closed the QUIC connection ({label}"
                res = ProbeResult(
                    name=name,
                    outcome=ProbeOutcome.ERROR,
                    detail=text + (f": {reason})" if reason else ")"),
                )
        elif self.versions is not None:
            offered_versions = ", ".join(f"0x{v:08x}" for v in self.versions[:6]) or "none"
            res = ProbeResult(
                name=name,
                outcome=ProbeOutcome.ERROR,
                detail=f"the server does not speak QUIC version 1 (it offers {offered_versions})",
            )
        elif self.unreadable and not self.initial_packets:
            res = ProbeResult(
                name=name,
                outcome=ProbeOutcome.MALFORMED,
                detail=f"got a UDP answer we could not read as QUIC ({self.problem})",
            )
        else:
            res = ProbeResult(name=name, outcome=ProbeOutcome.TIMEOUT)
        res.offered_groups = offered
        return res


def run_quic_probe(
    target: ResolvedTarget,
    port: int,
    name: str,
    groups: Sequence[int],
    timeout_s: float,
    options: ScanOptions,
    *,
    rng: Rng = os.urandom,
    retransmits: int = H3_RETRANSMITS,
) -> ProbeResult:
    """One QUIC connection attempt to ``target.ip:port`` over UDP. Never raises.

    The Initial is sent, then resent (new packet number) every ``timeout_s / (retransmits + 1)``
    seconds without an answer. A valid Retry is answered once, with its token.
    """
    start = time.monotonic()
    deadline = start + max(0.05, timeout_s)

    def finish(res: ProbeResult, sends: int) -> ProbeResult:
        res.offered_groups = list(groups)
        res.attempts = max(1, sends)
        res.elapsed_ms = max(0, int((time.monotonic() - start) * 1000))
        return res

    try:
        session = QuicSession(target.host, tuple(groups), rng=rng)
    except Exception as exc:
        err = ProbeResult(name=name, outcome=ProbeOutcome.ERROR)
        err.detail = f"could not build the QUIC Initial: {type(exc).__name__}"
        return finish(err, 0)
    try:
        sock = open_udp(target, timeout_s, options.ip_policy, port=port)
    except BlockedAddress as exc:
        return finish(ProbeResult(name=name, outcome=ProbeOutcome.ERROR, detail=str(exc)), 0)
    except OSError as exc:
        detail = f"could not open a UDP socket: {describe_socket_error(exc)}"
        return finish(ProbeResult(name=name, outcome=ProbeOutcome.ERROR, detail=detail), 0)

    interval = max(0.05, timeout_s) / (retransmits + 1)
    sends = 0
    next_send = start
    failure: ProbeResult | None = None
    try:
        while not session.done:
            now = time.monotonic()
            if now >= deadline:
                break
            if session.retry_pending:
                session.retry_pending = False
                sock.send(session.initial_datagram())
                next_send = now + interval
            elif now >= next_send and sends <= retransmits and not session.initial_packets:
                sock.send(session.initial_datagram())
                sends += 1
                next_send = now + interval
            wake = deadline if sends > retransmits or session.initial_packets else next_send
            sock.settimeout(max(0.01, min(wake, deadline) - time.monotonic()))
            try:
                data = sock.recv(RECV_SIZE)
            except TimeoutError:
                continue
            session.feed(data)
        if session.done:
            with_close = session.close_datagram()
            if with_close is not None:
                # Best effort; the server's idle timer frees the state anyway.
                with contextlib.suppress(OSError):
                    sock.send(with_close)
    except ConnectionRefusedError:
        failure = ProbeResult(
            name=name,
            outcome=ProbeOutcome.ERROR,
            detail=f"UDP port {port} is closed (ICMP port unreachable)",
        )
    except OSError as exc:
        failure = ProbeResult(
            name=name, outcome=ProbeOutcome.ERROR, detail=f"UDP: {describe_socket_error(exc)}"
        )
    finally:
        sock.close()

    if failure is not None and not session.done:
        return finish(failure, sends)
    res = session.result(name)
    if res.outcome == ProbeOutcome.TIMEOUT:
        waited = max(0.05, timeout_s)
        res.detail = (
            f"no complete QUIC answer within {waited:.1f} s"
            if session.initial_packets
            else f"no QUIC answer within {waited:.1f} s (UDP may be blocked)"
        )
    return finish(res, sends)


# --------------------------------------------------------------------------- alt-svc
_ALT_ENTRY = re.compile(r'^\s*([^=\s;]+)\s*=\s*"([^"]*)"')


def h3_alternatives(alt_svc: str) -> list[tuple[str, int]]:
    """``(host, port)`` for every ``h3`` entry of an Alt-Svc value; host "" means the same host."""
    out: list[tuple[str, int]] = []
    for part in alt_svc.split(","):
        match = _ALT_ENTRY.match(part)
        if not match or match.group(1).lower() != "h3":
            continue
        host, _, port_text = match.group(2).rpartition(":")
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            continue
        out.append((host.strip("[]").lower().rstrip("."), int(port_text)))
    return out


def pick_h3_port(alt_svc: str, target: ResolvedTarget) -> tuple[int | None, str]:
    """The UDP port to probe, or ``(None, reason)`` when no h3 alternative may be tested.

    Only the scanned host itself (same pinned IP) is ever contacted, and only on 443, 8443 or
    the TCP port being scanned (PLAN §10).
    """
    alts = h3_alternatives(alt_svc)
    if not alts:
        return None, "no usable h3 entry in alt-svc"
    allowed = H3_PORTS | {target.port}
    for host, port in alts:
        if host and host != target.host.lower():
            continue
        if port in allowed:
            return port, ""
    host, port = alts[0]
    if host and host != target.host.lower():
        return None, f"offered on another host ({host}), which is never contacted"
    return None, f"offered on UDP port {port}; only ports 443 and 8443 are tested"


# --------------------------------------------------------------------------- orchestration
_CLEAR_STATUSES = frozenset(
    {KexStatus.PQ_DEFAULT, KexStatus.PQ_SUPPORTED_NOT_PREFERRED, KexStatus.CLASSICAL_ONLY}
)


def classify_http3(port: int, preference: ProbeResult, pq: ProbeResult | None) -> Http3Result:
    """Pure classification of the HTTP/3 probes (mirrors the TCP rules where they apply)."""
    probes = [p for p in (preference, pq) if p is not None]
    pq_groups: list[int] = []
    for p in probes:
        g = p.selected_group
        ok = p.outcome in (ProbeOutcome.HRR, ProbeOutcome.SERVER_HELLO)
        if ok and g is not None and group_kind(g) == "pq_standard" and g not in pq_groups:
            pq_groups.append(g)
    answered = preference.outcome in (ProbeOutcome.HRR, ProbeOutcome.SERVER_HELLO)
    preferred = preference.selected_group if answered else None
    pq_supported = bool(pq_groups)
    pq_refused = (
        pq is not None
        and pq.outcome == ProbeOutcome.ALERT
        and pq.alert in constants.GROUP_REJECT_ALERTS
    )
    refused_both = (
        preference.outcome == ProbeOutcome.ALERT
        and preference.alert in constants.GROUP_REJECT_ALERTS
    )
    error: str | None = None
    if preferred is not None and group_kind(preferred) == "pq_standard":
        status = KexStatus.PQ_DEFAULT
    elif pq_supported:
        status = KexStatus.PQ_SUPPORTED_NOT_PREFERRED
    elif pq_refused and (preferred is not None or refused_both):
        status = KexStatus.CLASSICAL_ONLY
    elif preference.outcome in (ProbeOutcome.TIMEOUT, ProbeOutcome.ERROR, ProbeOutcome.SKIPPED):
        status = KexStatus.UNREACHABLE
        error = preference.detail or preference.outcome.value
    else:
        status = KexStatus.INCONCLUSIVE
        unclear = pq if answered and pq is not None else preference
        error = unclear.detail or f"unclear answer ({unclear.outcome.value})"
    # "tested": we know which key exchange a browser gets over HTTP/3.
    tested = status in _CLEAR_STATUSES or preferred is not None
    return Http3Result(
        port=port,
        tested=tested,
        kex_status=status,
        preferred_group=preferred,
        preferred_group_name=group_name(preferred) if preferred is not None else None,
        pq_groups=pq_groups,
        probes=probes,
        error=error,
    )


def _gated_probe(
    target: ResolvedTarget,
    port: int,
    name: str,
    groups: Sequence[int],
    options: ScanOptions,
    gate: ConnectionGate,
    rng: Rng,
) -> ProbeResult:
    try:
        with gate.slot() as left:
            timeout = min(H3_TIMEOUT_S, options.timeout_s, left)
            return run_quic_probe(target, port, name, groups, timeout, options, rng=rng)
    except BudgetExceeded as exc:
        return ProbeResult(
            name=name,
            outcome=ProbeOutcome.SKIPPED,
            offered_groups=list(groups),
            attempts=0,
            detail=str(exc),
        )


def probe_http3(
    target: ResolvedTarget,
    alt_svc: str,
    options: ScanOptions,
    *,
    gate: ConnectionGate | None = None,
    rng: Rng = os.urandom,
) -> Http3Result | None:
    """Test HTTP/3 key exchange when ``alt_svc`` offers ``h3``; ``None`` when it does not.

    One QUIC connection offering X25519MLKEM768 + x25519 (what a browser gets). Only when the
    server picks a classical group (or refuses both) a second one offers the standard
    post-quantum groups alone. Every connection goes through ``gate``. Never raises.
    """
    if not h3_alternatives(alt_svc):
        return None
    port, reason = pick_h3_port(alt_svc, target)
    if port is None:
        first_port = h3_alternatives(alt_svc)[0][1]
        return Http3Result(port=first_port, error=reason)
    if gate is None:
        gate = ConnectionGate(options.max_parallel, deadline=time.monotonic() + H3_TIMEOUT_S * 3)
    preference = _gated_probe(
        target, port, PREFERENCE_PROBE, H3_PREFERENCE_GROUPS, options, gate, rng
    )
    pq: ProbeResult | None = None
    preferred = preference.selected_group
    classical_pick = (
        preference.outcome in (ProbeOutcome.HRR, ProbeOutcome.SERVER_HELLO)
        and preferred is not None
        and group_kind(preferred) != "pq_standard"
    )
    if classical_pick or preference.outcome == ProbeOutcome.ALERT:
        pq = _gated_probe(target, port, PQ_PROBE, H3_PQ_GROUPS, options, gate, rng)
    return classify_http3(port, preference, pq)
