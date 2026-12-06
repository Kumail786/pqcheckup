"""HTTP/3 (QUIC v1) probe: RFC 9001 vectors, packet parsing, the UDP probe and classification.

Offline: synthetic server packets are built with the RFC 9001 server keys; the end-to-end tests
talk to :class:`tests.net.fake_quic.FakeQuicServer` on 127.0.0.1.
"""

from __future__ import annotations

import socket
import time

import pytest

from pqcheckup.models import (
    IpPolicy,
    KexStatus,
    ProbeOutcome,
    ProbeResult,
    ResolvedTarget,
    ScanOptions,
)
from pqcheckup.net import quicprobe as q
from pqcheckup.net.connect import ConnectionGate
from tests.net.fake_quic import (
    FakeQuicServer,
    QuicBehavior,
    ack_frame,
    bare_hrr,
    bare_server_hello_13,
    client_hello_extensions,
    close_frame,
    junk_handshake_packet,
    legacy_session_id,
    parse_client_initial,
    retry_packet,
    server_initial,
    transport_params,
    version_negotiation,
)

OPTS = ScanOptions(timeout_s=2)

# --------------------------------------------------------------------------- RFC 9001 Appendix A
RFC_DCID = bytes.fromhex("8394c8f03e515708")
CLIENT_CRYPTO_FRAME = bytes.fromhex(
    "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"
    "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"
    "616d706c652e636f6dff01000100000a00080006001d00170018001000070005"
    "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba"
    "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400"
    "0d0010000e0403050306030203080408050806002d00020101001c0002400100"
    "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000"
    "75300901100f088394c8f03e51570806048000ffff"
)
CLIENT_HEADER = bytes.fromhex("c300000001088394c8f03e5157080000449e00000002")
CLIENT_PROTECTED = bytes.fromhex(
    "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11"
    "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399"
    "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c"
    "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212"
    "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5"
    "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208"
    "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec"
    "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3"
    "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db"
    "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c"
    "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8"
    "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556"
    "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74"
    "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a"
    "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00"
    "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632"
    "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964"
    "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd"
    "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff"
    "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198"
    "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd"
    "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73"
    "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f"
    "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e"
    "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade"
    "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047"
    "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2"
    "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4"
    "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0"
    "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e"
    "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0"
    "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400"
    "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab"
    "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9"
    "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4"
    "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064"
    "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241"
    "e221af44860018ab0856972e194cd934"
)
SERVER_PAYLOAD = bytes.fromhex(
    "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
    "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
    "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
    "020304"
)
SERVER_HEADER = bytes.fromhex("c1000000010008f067a5502a4262b50040750001")
SERVER_PROTECTED = bytes.fromhex(
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
    "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
    "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
    "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
    "2158407dd074ee"
)
RETRY_PACKET = bytes.fromhex(
    "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba"
)


def test_rfc9001_a1_initial_secrets_and_keys() -> None:
    assert q.hkdf_extract(q.INITIAL_SALT_V1, RFC_DCID).hex() == (
        "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
    )
    client_secret, server_secret = q.initial_secrets(RFC_DCID)
    assert client_secret.hex() == (
        "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
    )
    assert server_secret.hex() == (
        "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
    )
    client, server = q.initial_keys(RFC_DCID)
    assert client.key.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert client.iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert client.hp.hex() == "9f50449e04a0e810283a1e9933adedd2"
    assert server.key.hex() == "cf3a5331653c364c88f0f379b6067e37"
    assert server.iv.hex() == "0ac1493ca1905853b0bba03e"
    assert server.hp.hex() == "c206b8d9b9f0f37644430b490eeaa314"


def test_rfc9001_a2_client_initial_protection() -> None:
    client, _ = q.initial_keys(RFC_DCID)
    payload = CLIENT_CRYPTO_FRAME + bytes(1162 - len(CLIENT_CRYPTO_FRAME))
    header = q.build_long_header(
        q.PACKET_INITIAL, RFC_DCID, b"", payload_len=len(payload), pn=2, pn_len=4
    )
    assert header == CLIENT_HEADER
    protected = q.seal_long_header_packet(client, header, 4, payload)
    assert protected == CLIENT_PROTECTED
    assert len(protected) == q.MIN_CLIENT_DATAGRAM
    plain_header, pn, plain = q.open_long_header_packet(client, CLIENT_PROTECTED, 18)
    assert (plain_header, pn, plain) == (CLIENT_HEADER, 2, payload)


def test_rfc9001_a3_server_initial_protection_and_parsing() -> None:
    _, server = q.initial_keys(RFC_DCID)
    header = q.build_long_header(
        q.PACKET_INITIAL,
        b"",
        bytes.fromhex("f067a5502a4262b5"),
        payload_len=len(SERVER_PAYLOAD),
        pn=1,
    )
    assert header == SERVER_HEADER
    assert q.seal_long_header_packet(server, header, 2, SERVER_PAYLOAD) == SERVER_PROTECTED
    # The probe reads the RFC's server Initial: ACK + ServerHello choosing x25519.
    session = q.QuicSession("example.com", (0x001D,), dcid=RFC_DCID, scid=b"")
    session.feed(SERVER_PROTECTED)
    assert session.initial_packets == 1 and session.unreadable == 0
    assert session.server_scid == bytes.fromhex("f067a5502a4262b5")
    res = session.result("rfc")
    assert res.outcome == ProbeOutcome.SERVER_HELLO and not res.is_hrr
    assert (res.selected_group, res.selected_version, res.cipher_suite) == (0x001D, 0x0304, 0x1301)
    assert res.server_share_len == 32


def test_rfc9001_a4_retry_integrity_and_handling() -> None:
    body, tag = RETRY_PACKET[:-16], RETRY_PACKET[-16:]
    assert q.retry_integrity_tag(RFC_DCID, body) == tag
    session = q.QuicSession("example.com", (0x11EC,), dcid=RFC_DCID, scid=b"")
    session.feed(RETRY_PACKET)
    assert session.retried and session.retry_pending
    assert session.token == b"token"
    assert session.dcid == bytes.fromhex("f067a5502a4262b5")
    # The next Initial goes to the new connection ID, carries the token and uses new keys.
    rec = parse_client_initial(session.initial_datagram())
    assert (rec.dcid, rec.token) == (bytes.fromhex("f067a5502a4262b5"), b"token")
    # A second Retry is ignored (RFC 9000 §17.2.5.2).
    session.feed(RETRY_PACKET)
    assert session.token == b"token" and session.skipped == 1


def test_retry_with_a_bad_tag_is_ignored() -> None:
    session = q.QuicSession("example.com", (0x11EC,), dcid=RFC_DCID, scid=b"")
    session.feed(RETRY_PACKET[:-1] + bytes([RETRY_PACKET[-1] ^ 1]))
    assert not session.retried and session.unreadable == 1
    assert session.dcid == RFC_DCID


# --------------------------------------------------------------------------- varints
@pytest.mark.parametrize(
    ("encoded", "value"),
    [  # RFC 9000 Appendix A.1
        ("c2197c5eff14e88c", 151288809941952652),
        ("9d7f3e7d", 494878333),
        ("7bbd", 15293),
        ("25", 37),
        ("4025", 37),
    ],
)
def test_varints(encoded: str, value: int) -> None:
    raw = bytes.fromhex(encoded)
    assert q.decode_varint(raw, 0) == (value, len(raw))
    assert q.encode_varint(value, len(raw)) == raw


def test_varint_limits() -> None:
    assert q.encode_varint(63) == b"\x3f" and len(q.encode_varint(64)) == 2
    with pytest.raises(ValueError):
        q.encode_varint(1 << 62)
    with pytest.raises(ValueError):
        q.encode_varint(64, 1)


# --------------------------------------------------------------------------- client Initial
def test_client_initial_is_a_valid_quic_client_hello() -> None:
    session = q.QuicSession("www.example.com", q.H3_PREFERENCE_GROUPS)
    datagram = session.initial_datagram()
    assert len(datagram) == q.MIN_CLIENT_DATAGRAM
    rec = parse_client_initial(datagram)
    assert (rec.dcid, rec.scid, rec.token, rec.pn) == (session.dcid, session.scid, b"", 0)
    assert len(rec.dcid) == 8 and len(rec.scid) == 8
    hello = rec.hello
    assert hello is not None
    assert hello.groups == [0x11EC, 0x001D]
    assert hello.key_shares == {}  # empty key_share: the server must answer with an HRR
    assert hello.versions == [0x0304]
    assert hello.sni == "www.example.com"
    assert legacy_session_id(rec.client_hello) == b""  # RFC 9001 §8.4
    exts = client_hello_extensions(rec.client_hello)
    assert exts[q.EXT_ALPN] == b"\x00\x03\x02h3"
    params = transport_params(exts[q.EXT_QUIC_TRANSPORT_PARAMETERS])
    assert params[0x0F] == session.scid  # initial_source_connection_id
    assert q.decode_varint(params[0x03], 0)[0] >= 1200  # max_udp_payload_size
    # Retransmissions use fresh packet numbers.
    assert parse_client_initial(session.initial_datagram()).pn == 1


def test_tcp_client_hello_is_unchanged_by_the_quic_options() -> None:
    from pqcheckup.net.tlswire import build_client_hello_tls13, client_hello_tls13_message

    chunks = iter([b"\x11" * 32, b"\x22" * 32, b"\x11" * 32, b"\x22" * 32])
    record = build_client_hello_tls13("a.example", (0x11EC,), rng=lambda n: next(chunks))
    message = client_hello_tls13_message("a.example", (0x11EC,), rng=lambda n: next(chunks))
    assert record[5:] == message
    assert b"\x20" + b"\x22" * 32 in message  # compatibility session id kept for TCP


# --------------------------------------------------------------------------- server datagrams
SERVER_CID = b"\x5e" * 8


def _session(groups: tuple[int, ...] = q.H3_PREFERENCE_GROUPS) -> q.QuicSession:
    return q.QuicSession("fake.test", groups, dcid=b"\xd1" * 8, scid=b"\xc5" * 8)


def _initial(session: q.QuicSession, frames: bytes, pn: int = 0) -> bytes:
    return server_initial(session.our_dcid, session.our_scid, SERVER_CID, frames, pn=pn)


def _decrypt_client_packet(datagram: bytes, s: q.QuicSession) -> tuple[bytes, int]:
    """(DCID, first frame type) of a client packet; keys still come from the original DCID."""
    client_keys = q.initial_keys(s.our_dcid)[0]
    p = 6
    dcid = datagram[p : p + datagram[5]]
    p += len(dcid)
    p += 1 + datagram[p]
    token_len, p = q.decode_varint(datagram, p)
    p += token_len
    length, pn_offset = q.decode_varint(datagram, p)
    _, _, payload = q.open_long_header_packet(
        client_keys, datagram[: pn_offset + length], pn_offset
    )
    return dcid, payload[0]


def test_hrr_naming_x25519mlkem768() -> None:
    s = _session()
    s.feed(_initial(s, ack_frame(0) + q.crypto_frame(0, bare_hrr(0x11EC))))
    res = s.result("h3:preference")
    assert res.outcome == ProbeOutcome.HRR and res.is_hrr
    assert res.selected_group == 0x11EC and res.selected_version == 0x0304
    assert res.offered_groups == [0x11EC, 0x001D]
    assert s.server_scid == SERVER_CID
    # The polite close goes to the server's connection ID in an Initial padded to 1,200 bytes.
    close = s.close_datagram()
    assert close is not None and len(close) == q.MIN_CLIENT_DATAGRAM
    assert _decrypt_client_packet(close, s) == (SERVER_CID, q.FRAME_CLOSE)


def test_server_hello_with_a_share() -> None:
    s = _session()
    s.feed(_initial(s, ack_frame(0) + q.crypto_frame(0, bare_server_hello_13(0x001D, 32))))
    res = s.result("x")
    assert res.outcome == ProbeOutcome.SERVER_HELLO
    assert (res.selected_group, res.server_share_len) == (0x001D, 32)


def test_connection_close_with_tls_alert() -> None:
    s = _session(q.H3_PQ_GROUPS)
    s.feed(_initial(s, ack_frame(0) + close_frame(q.CRYPTO_ERROR_BASE + 40)))
    res = s.result("h3:pq")
    assert res.outcome == ProbeOutcome.ALERT and res.alert == 40
    assert "handshake_failure" in res.detail
    assert s.close_datagram() is None  # the server already closed


def test_connection_close_with_transport_error() -> None:
    s = _session()
    s.feed(_initial(s, ack_frame(0) + close_frame(0x02, b"busy\x00")))
    res = s.result("x")
    assert res.outcome == ProbeOutcome.ERROR
    assert "CONNECTION_REFUSED" in res.detail and "busy" in res.detail


def test_version_negotiation_without_v1() -> None:
    s = _session()
    s.feed(version_negotiation(s.our_dcid, s.our_scid, [0x6B3343CF, 0xFF00001D]))
    res = s.result("x")
    assert res.outcome == ProbeOutcome.ERROR
    assert "version 1" in res.detail and "0x6b3343cf" in res.detail


def test_version_negotiation_listing_v1_or_for_someone_else_is_ignored() -> None:
    s = _session()
    s.feed(version_negotiation(s.our_dcid, s.our_scid, [q.QUIC_V1, 0x6B3343CF]))
    s.feed(version_negotiation(b"\x00" * 8, s.our_scid, [0x6B3343CF]))
    assert s.versions is None and not s.done and s.skipped == 2


def test_coalesced_initial_handshake_and_short_header_packets() -> None:
    s = _session()
    datagram = _initial(s, ack_frame(0) + q.crypto_frame(0, bare_hrr(0x11EC)))
    datagram += junk_handshake_packet(s.our_scid, SERVER_CID)
    datagram += b"\x40" + s.our_scid + b"\x99" * 40
    s.feed(datagram)
    assert s.result("x").selected_group == 0x11EC
    # Handshake first, then the Initial: the Handshake packet is skipped, the Initial read.
    s2 = _session()
    s2.feed(
        junk_handshake_packet(s2.our_scid, SERVER_CID)
        + _initial(s2, ack_frame(0) + q.crypto_frame(0, bare_hrr(0x11EC)))
    )
    assert s2.skipped == 1 and s2.result("x").selected_group == 0x11EC


def test_crypto_frames_out_of_order_across_datagrams() -> None:
    s = _session()
    hrr = bare_hrr(0x11EC)
    s.feed(_initial(s, q.crypto_frame(30, hrr[30:]), pn=1))
    assert not s.done
    s.feed(_initial(s, ack_frame(0) + q.crypto_frame(0, hrr[:10])))
    assert not s.done
    s.feed(_initial(s, q.crypto_frame(5, hrr[5:30]), pn=2))  # overlaps what we have
    assert s.done and s.hello == hrr
    assert s.result("x").selected_group == 0x11EC


def test_ack_only_initial_is_not_an_answer_yet() -> None:
    s = _session()
    s.feed(_initial(s, ack_frame(0) + b"\x01"))  # ACK + PING
    assert s.initial_packets == 1 and not s.done
    assert s.result("x").outcome == ProbeOutcome.TIMEOUT


@pytest.mark.parametrize(
    "garbage",
    [
        b"",
        b"\x01" + b"\x00" * 40,  # short header first
        b"\xc0\x00",  # truncated long header
        b"\xc0\x00\x00\x00\x01\x30" + b"\x00" * 60,  # connection ID too long
        b"\xc0\xde\xad\xbe\xef\x00\x00" + b"\x00" * 30,  # unknown version
    ],
)
def test_garbage_is_unreadable_never_an_exception(garbage: bytes) -> None:
    s = _session()
    s.feed(garbage)
    assert not s.done
    assert s.result("x").outcome in (ProbeOutcome.MALFORMED, ProbeOutcome.TIMEOUT)


def test_initial_that_does_not_decrypt_or_is_for_another_connection() -> None:
    s = _session()
    good = _initial(s, ack_frame(0) + q.crypto_frame(0, bare_hrr(0x11EC)))
    s.feed(good[:-1] + bytes([good[-1] ^ 0xFF]))  # broken AEAD tag
    assert s.unreadable == 1 and not s.done
    other = server_initial(s.our_dcid, b"\x00" * 8, SERVER_CID, q.crypto_frame(0, bare_hrr(0x11EC)))
    s.feed(other)
    assert s.skipped == 1 and not s.done
    res = s.result("x")
    assert res.outcome == ProbeOutcome.MALFORMED and "did not decrypt" in res.detail


def test_truncated_and_unknown_frames_are_unreadable() -> None:
    s = _session()
    s.feed(_initial(s, b"\x06\x00\x40\x50\x01"))  # CRYPTO frame longer than the packet
    s.feed(_initial(s, b"\x08\x00", pn=1))  # STREAM frame: not allowed in Initial packets
    assert s.unreadable == 2 and not s.done


def test_retry_is_ignored_after_a_server_initial() -> None:
    s = _session()
    s.feed(_initial(s, ack_frame(0)))
    s.feed(retry_packet(s.our_dcid, s.our_scid, b"\x7a" * 8, b"tok"))
    assert not s.retried and s.skipped == 1


# --------------------------------------------------------------------------- the UDP probe
def test_probe_gets_hrr_and_closes_politely() -> None:
    with FakeQuicServer(QuicBehavior()) as srv:
        res = q.run_quic_probe(
            srv.target(), srv.port, "h3:preference", q.H3_PREFERENCE_GROUPS, 2.0, OPTS
        )
        time.sleep(0.1)
        datagrams = srv.datagrams
    assert res.outcome == ProbeOutcome.HRR and res.selected_group == 0x11EC
    assert res.attempts == 1 and res.elapsed_ms < 1000
    assert [d.size for d in datagrams] == [1200, 1200]
    assert datagrams[0].hello is not None and datagrams[1].close
    assert datagrams[1].dcid == b"\x5e" * 8


def test_probe_follows_one_retry_with_the_token() -> None:
    with FakeQuicServer(QuicBehavior(retry=True)) as srv:
        res = q.run_quic_probe(srv.target(), srv.port, "x", q.H3_PREFERENCE_GROUPS, 2.0, OPTS)
        time.sleep(0.1)
        datagrams = srv.datagrams
    assert res.outcome == ProbeOutcome.HRR and res.selected_group == 0x11EC
    first, second = datagrams[0], datagrams[1]
    assert first.token == b"" and second.token == b"retry-token"
    assert second.dcid == b"\x7a" * 8 and second.scid == first.scid
    assert second.pn > first.pn  # packet numbers continue after a Retry


def test_probe_classical_server_refuses_pq_only_hello() -> None:
    with FakeQuicServer(QuicBehavior(groups=frozenset({0x001D}))) as srv:
        pref = q.run_quic_probe(srv.target(), srv.port, "a", q.H3_PREFERENCE_GROUPS, 2.0, OPTS)
        pq = q.run_quic_probe(srv.target(), srv.port, "b", q.H3_PQ_GROUPS, 2.0, OPTS)
    assert pref.outcome == ProbeOutcome.HRR and pref.selected_group == 0x001D
    assert pq.outcome == ProbeOutcome.ALERT and pq.alert == 40


@pytest.mark.parametrize(
    ("behavior", "outcome"),
    [
        (QuicBehavior(split_crypto=True), ProbeOutcome.HRR),
        (QuicBehavior(coalesce_junk=True), ProbeOutcome.HRR),
        (QuicBehavior(reply="server_hello"), ProbeOutcome.SERVER_HELLO),
        (QuicBehavior(reply="version_negotiation"), ProbeOutcome.ERROR),
        (QuicBehavior(reply="transport_close"), ProbeOutcome.ERROR),
    ],
)
def test_probe_outcomes(behavior: QuicBehavior, outcome: ProbeOutcome) -> None:
    with FakeQuicServer(behavior) as srv:
        res = q.run_quic_probe(srv.target(), srv.port, "x", q.H3_PREFERENCE_GROUPS, 2.0, OPTS)
    assert res.outcome == outcome, res


def test_silent_server_times_out_after_two_retransmits() -> None:
    with FakeQuicServer(QuicBehavior(reply="silent")) as srv:
        start = time.monotonic()
        res = q.run_quic_probe(srv.target(), srv.port, "x", q.H3_PREFERENCE_GROUPS, 0.9, OPTS)
        elapsed = time.monotonic() - start
        time.sleep(0.05)
        datagrams = srv.datagrams
    assert res.outcome == ProbeOutcome.TIMEOUT and "UDP may be blocked" in res.detail
    assert res.attempts == 3 and [d.pn for d in datagrams] == [0, 1, 2]
    assert 0.8 <= elapsed < 1.5


def test_garbage_answers_end_as_malformed() -> None:
    with FakeQuicServer(QuicBehavior(reply="garbage")) as srv:
        res = q.run_quic_probe(srv.target(), srv.port, "x", q.H3_PREFERENCE_GROUPS, 0.6, OPTS)
    assert res.outcome == ProbeOutcome.MALFORMED and "could not read" in res.detail


def test_closed_udp_port_is_an_error_not_a_crash() -> None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    target = ResolvedTarget("fake.test", "127.0.0.1", port, ("127.0.0.1",))
    res = q.run_quic_probe(target, port, "x", q.H3_PREFERENCE_GROUPS, 0.6, OPTS)
    # ICMP port unreachable is reported where the OS delivers it; otherwise a timeout.
    assert res.outcome in (ProbeOutcome.ERROR, ProbeOutcome.TIMEOUT)
    if res.outcome == ProbeOutcome.ERROR:
        assert "closed" in res.detail


def test_blocked_address_is_refused_before_sending() -> None:
    target = ResolvedTarget("localhost", "127.0.0.1", 443, ("127.0.0.1",))
    res = q.run_quic_probe(
        target, 443, "x", q.H3_PREFERENCE_GROUPS, 1.0, ScanOptions(ip_policy=IpPolicy.PUBLIC_ONLY)
    )
    assert res.outcome == ProbeOutcome.ERROR and "loopback" in res.detail
    assert res.elapsed_ms < 500


# --------------------------------------------------------------------------- alt-svc
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ('h3=":443"; ma=86400', [("", 443)]),
        ('h3=":443"; ma=2592000,h3-29=":443"; ma=2592000', [("", 443)]),
        ('h2=":443", H3="alt.example.com:8443"', [("alt.example.com", 8443)]),
        ('h3="[2001:db8::1]:443"', [("2001:db8::1", 443)]),
        ('h3=":0", h3=":x", h3="", h3-29=":443"', []),
        ("clear", []),
        ("", []),
    ],
)
def test_h3_alternatives(value: str, expected: list[tuple[str, int]]) -> None:
    assert q.h3_alternatives(value) == expected


def test_pick_h3_port_policy() -> None:
    t = ResolvedTarget("www.example.com", "192.0.2.1", 443, ("192.0.2.1",))
    assert q.pick_h3_port('h3=":443"', t) == (443, "")
    assert q.pick_h3_port('h3=":8443"', t) == (8443, "")
    assert q.pick_h3_port('h3="www.example.com:443"', t) == (443, "")
    port, reason = q.pick_h3_port('h3=":53"', t)
    assert port is None and "port 53" in reason
    port, reason = q.pick_h3_port('h3="cdn.other.net:443"', t)
    assert port is None and "another host" in reason
    assert q.pick_h3_port('h3="cdn.other.net:443", h3=":443"', t) == (443, "")
    # The TCP port being scanned is allowed too (local tests, --port).
    t2 = ResolvedTarget("fake.test", "127.0.0.1", 50443, ("127.0.0.1",))
    assert q.pick_h3_port('h3=":50443"', t2) == (50443, "")


# --------------------------------------------------------------------------- classification
def _probe(
    outcome: ProbeOutcome, group: int | None = None, alert: int | None = None
) -> ProbeResult:
    return ProbeResult(
        name="h3",
        outcome=outcome,
        is_hrr=outcome == ProbeOutcome.HRR,
        selected_group=group,
        alert=alert,
        detail="no QUIC answer within 3.0 s" if outcome == ProbeOutcome.TIMEOUT else "",
    )


HRR, ALERT, TIMEOUT = ProbeOutcome.HRR, ProbeOutcome.ALERT, ProbeOutcome.TIMEOUT
CLEAR = (KexStatus.PQ_DEFAULT, KexStatus.PQ_SUPPORTED_NOT_PREFERRED, KexStatus.CLASSICAL_ONLY)
NOT_PREFERRED = KexStatus.PQ_SUPPORTED_NOT_PREFERRED


@pytest.mark.parametrize(
    ("pref", "pq", "status", "tested", "preferred", "pq_groups"),
    [
        (_probe(HRR, 0x11EC), None, KexStatus.PQ_DEFAULT, True, 0x11EC, [0x11EC]),
        (_probe(HRR, 0x001D), _probe(HRR, 0x11EB), NOT_PREFERRED, True, 0x001D, [0x11EB]),
        (_probe(HRR, 0x001D), _probe(ALERT, alert=40), KexStatus.CLASSICAL_ONLY, True, 0x001D, []),
        (
            _probe(ALERT, alert=40),
            _probe(ALERT, alert=71),
            KexStatus.CLASSICAL_ONLY,
            True,
            None,
            [],
        ),
        (_probe(ALERT, alert=40), _probe(HRR, 0x11ED), NOT_PREFERRED, True, None, [0x11ED]),
        (_probe(HRR, 0x001D), _probe(TIMEOUT), KexStatus.INCONCLUSIVE, True, 0x001D, []),
        (_probe(TIMEOUT), None, KexStatus.UNREACHABLE, False, None, []),
        (_probe(ProbeOutcome.ERROR), None, KexStatus.UNREACHABLE, False, None, []),
        (_probe(ProbeOutcome.MALFORMED), None, KexStatus.INCONCLUSIVE, False, None, []),
        (
            _probe(ALERT, alert=109),
            _probe(ALERT, alert=109),
            KexStatus.INCONCLUSIVE,
            False,
            None,
            [],
        ),
    ],
)
def test_classify_http3(
    pref: ProbeResult,
    pq: ProbeResult | None,
    status: KexStatus,
    tested: bool,
    preferred: int | None,
    pq_groups: list[int],
) -> None:
    res = q.classify_http3(443, pref, pq)
    assert (res.kex_status, res.tested, res.preferred_group, res.pq_groups) == (
        status,
        tested,
        preferred,
        pq_groups,
    )
    assert res.probes == [p for p in (pref, pq) if p is not None]
    assert (res.error is None) == (status in CLEAR)


# --------------------------------------------------------------------------- probe_http3
def test_probe_http3_pq_default_uses_one_connection() -> None:
    with FakeQuicServer(QuicBehavior()) as srv:
        gate = ConnectionGate(4, deadline=time.monotonic() + 10)
        res = q.probe_http3(srv.target(), f'h3=":{srv.port}"; ma=86400', OPTS, gate=gate)
    assert res is not None and res.tested and res.kex_status == KexStatus.PQ_DEFAULT
    assert res.port == srv.port and res.preferred_group_name == "X25519MLKEM768"
    assert [p.name for p in res.probes] == ["h3:preference"]
    assert len(gate.starts) == 1


def test_probe_http3_classical_preference_needs_two_connections() -> None:
    behavior = QuicBehavior(server_preference=(0x001D, 0x11EC))
    with FakeQuicServer(behavior) as srv:
        gate = ConnectionGate(4, deadline=time.monotonic() + 10)
        res = q.probe_http3(srv.target(), f'h3=":{srv.port}"', OPTS, gate=gate)
    assert res is not None and res.kex_status == KexStatus.PQ_SUPPORTED_NOT_PREFERRED
    assert res.preferred_group == 0x001D and res.pq_groups == [0x11EC]
    assert [p.name for p in res.probes] == ["h3:preference", "h3:pq"]
    assert len(gate.starts) == 2


def test_probe_http3_classical_only_server() -> None:
    with FakeQuicServer(QuicBehavior(groups=frozenset({0x001D}))) as srv:
        res = q.probe_http3(srv.target(), f'h3=":{srv.port}"', OPTS)
    assert res is not None and res.tested and res.kex_status == KexStatus.CLASSICAL_ONLY
    assert res.preferred_group_name == "x25519" and res.pq_groups == []


def test_probe_http3_not_offered_or_not_allowed() -> None:
    t = ResolvedTarget("fake.test", "127.0.0.1", 443, ("127.0.0.1",))
    assert q.probe_http3(t, 'h2=":443"', OPTS) is None
    res = q.probe_http3(t, 'h3=":9443"', OPTS)
    assert res is not None and not res.tested and res.kex_status is None and res.probes == []
    assert res.port == 9443 and res.error is not None and "9443" in res.error


def test_probe_http3_spent_budget_skips() -> None:
    t = ResolvedTarget("fake.test", "127.0.0.1", 443, ("127.0.0.1",))
    gate = ConnectionGate(4, deadline=time.monotonic() - 1)
    res = q.probe_http3(t, 'h3=":443"', OPTS, gate=gate)
    assert res is not None and not res.tested and res.kex_status == KexStatus.UNREACHABLE
    assert res.probes[0].outcome == ProbeOutcome.SKIPPED
