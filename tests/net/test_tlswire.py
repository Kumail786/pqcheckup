"""tlswire: builders match the prototype byte for byte; the parser never raises.

IMPLEMENTATION_PLAN §9, row "tlswire".
"""

from __future__ import annotations

import importlib.util
import random
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from types import ModuleType

import pytest

from pqcheckup import constants
from pqcheckup.models import ProbeOutcome
from pqcheckup.net import tlswire
from pqcheckup.net.tlswire import (
    build_client_hello_legacy,
    build_client_hello_tls13,
    parse_server_response,
    read_server_flight,
)
from tests.conftest import ROOT
from tests.net import fake_tls


def _load_prototype() -> ModuleType:
    path = ROOT / "tools" / "prototype_hrr_probe.py"
    spec = importlib.util.spec_from_file_location("prototype_hrr_probe", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _counter_rng(seed: int) -> Callable[[int], bytes]:
    state = {"n": seed}

    def rng(n: int) -> bytes:
        out = bytes((state["n"] + i) % 256 for i in range(n))
        state["n"] += 7
        return out

    return rng


# --------------------------------------------------------------------------- builders
@pytest.mark.parametrize(
    ("host", "groups"),
    [
        ("google.com", [0x11EC]),
        ("www.shop.example", [0x11EC, 0x001D]),
        ("github.com", [0x001D]),
        ("example.org", [0x6399]),
        ("xn--bcher-kva.de", [0x11EB, 0x11ED, 0x0200]),
    ],
)
def test_tls13_hello_is_byte_identical_to_prototype(
    monkeypatch: pytest.MonkeyPatch, host: str, groups: list[int]
) -> None:
    proto = _load_prototype()
    monkeypatch.setattr(proto.os, "urandom", _counter_rng(11))
    expected = proto.client_hello(host, groups)
    monkeypatch.undo()
    assert build_client_hello_tls13(host, groups, rng=_counter_rng(11)) == expected


def test_tls13_hello_key_shares_follow_group_order() -> None:
    shares = {0x001D: b"\x01" * 32, 0x11EC: b"\x02" * 1216}
    hello = build_client_hello_tls13("a.example", (0x11EC, 0x001D, 0x0017), shares)
    parsed = fake_tls.parse_client_hello(hello)
    assert parsed.groups == [0x11EC, 0x001D, 0x0017]
    assert list(parsed.key_shares.items()) == [(0x11EC, 1216), (0x001D, 32)]
    assert parsed.versions == [0x0304]
    assert parsed.sni == "a.example"
    assert parsed.record_len == len(hello)
    assert len(hello) > 1400  # the realistic hello really is "big"


def test_tls13_hello_without_sni_for_ip_literals() -> None:
    parsed = fake_tls.parse_client_hello(build_client_hello_tls13("192.0.2.1", [0x001D]))
    assert parsed.sni is None
    parsed6 = fake_tls.parse_client_hello(build_client_hello_tls13("2001:db8::1", [0x001D]))
    assert parsed6.sni is None


@pytest.mark.parametrize("version", [0x0301, 0x0302, 0x0303])
def test_legacy_hello_layout(version: int) -> None:
    hello = build_client_hello_legacy("legacy.example", version, rng=_counter_rng(3))
    parsed = fake_tls.parse_client_hello(hello)
    assert parsed.legacy_version == version
    assert parsed.versions == []  # no supported_versions extension
    assert parsed.groups == [0x001D, 0x0017, 0x0018]
    assert parsed.sni == "legacy.example"
    body = hello[9:]
    suites_at = 2 + 32 + 1  # version, random, empty session id length
    n = int.from_bytes(body[suites_at : suites_at + 2], "big")
    suites = [
        int.from_bytes(body[suites_at + 2 + i : suites_at + 4 + i], "big") for i in range(0, n, 2)
    ]
    assert tuple(suites) == constants.LEGACY_CIPHER_SUITES
    has_sigalgs = struct.pack(">H", 0x000D) in hello[suites_at + 2 + n :]
    assert has_sigalgs == (version == 0x0303)


def test_legacy_hello_rejects_tls13() -> None:
    with pytest.raises(ValueError, match="unsupported legacy version"):
        build_client_hello_legacy("x.example", 0x0304)


# --------------------------------------------------------------------------- parser: canned
def test_parse_hrr() -> None:
    r = parse_server_response(fake_tls.hrr(0x11EC), name="group:0x11ec")
    assert r.outcome == ProbeOutcome.HRR and r.is_hrr
    assert r.selected_group == 0x11EC
    assert r.selected_version == 0x0304
    assert r.cipher_suite == 0x1301
    assert r.server_share_len is None
    assert r.name == "group:0x11ec"
    assert not r.downgrade_sentinel


def test_parse_tls13_server_hello_with_pq_share() -> None:
    r = parse_server_response(fake_tls.server_hello_13(0x11EC, 1120))
    assert r.outcome == ProbeOutcome.SERVER_HELLO and not r.is_hrr
    assert (r.selected_group, r.server_share_len, r.selected_version) == (0x11EC, 1120, 0x0304)


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (40, "handshake_failure"),
        (70, "protocol_version"),
        (71, "insufficient_security"),
        (99, "alert 99"),
    ],
)
def test_parse_alert(code: int, name: str) -> None:
    r = parse_server_response(fake_tls.alert(code))
    assert r.outcome == ProbeOutcome.ALERT
    assert r.alert == code
    assert r.detail == name


def test_parse_tls12_with_downgrade_sentinel() -> None:
    r = parse_server_response(fake_tls.server_hello_legacy(0x0303, sentinel=True))
    assert r.outcome == ProbeOutcome.SERVER_HELLO
    assert r.selected_version == 0x0303
    assert r.downgrade_sentinel
    assert r.cipher_suite == 0xC02F
    assert r.detail == "TLS 1.2"
    plain = parse_server_response(fake_tls.server_hello_legacy(0x0303, sentinel=False))
    assert not plain.downgrade_sentinel


def test_parse_tls11_sentinel() -> None:
    r = parse_server_response(fake_tls.server_hello_legacy(0x0302, sentinel=True))
    assert r.selected_version == 0x0302 and r.downgrade_sentinel


def test_parse_fragmented_handshake() -> None:
    whole = fake_tls.hrr(0x001D)
    payload = whole[5:]
    split = (
        struct.pack(">BHH", 0x16, 0x0303, 10)
        + payload[:10]
        + struct.pack(">BHH", 0x16, 0x0303, len(payload) - 10)
        + payload[10:]
    )
    r = parse_server_response(split)
    assert r.outcome == ProbeOutcome.HRR and r.selected_group == 0x001D


def test_parse_empty_is_closed() -> None:
    assert parse_server_response(b"").outcome == ProbeOutcome.CLOSED


@pytest.mark.parametrize(
    "data",
    [b"HTTP/1.1 400 Bad Request\r\n\r\n", b"SSH-2.0-x\r\n", b"\x00", b"\x16\x02\x00\x00\x00"],
)
def test_parse_non_tls(data: bytes) -> None:
    r = parse_server_response(data)
    assert r.outcome == ProbeOutcome.MALFORMED
    assert r.detail == "not TLS"


def test_every_truncation_is_malformed() -> None:
    for message in (
        fake_tls.hrr(0x11EC),
        fake_tls.server_hello_13(0x11EC, 1120),
        fake_tls.alert(40),
    ):
        for cut in range(1, len(message)):
            r = parse_server_response(message[:cut])
            assert r.outcome == ProbeOutcome.MALFORMED, (cut, r)


def test_wrong_handshake_type_is_malformed() -> None:
    msg = bytearray(fake_tls.hrr(0x001D))
    msg[5] = 0x0B  # Certificate instead of ServerHello
    r = parse_server_response(bytes(msg))
    assert r.outcome == ProbeOutcome.MALFORMED
    assert "unexpected handshake message type" in r.detail


def test_two_thousand_random_strings_never_raise() -> None:
    rnd = random.Random(20261206)
    outcomes = set(ProbeOutcome)
    for i in range(2000):
        n = rnd.randrange(0, 300)
        data = bytes(rnd.randrange(256) for _ in range(n))
        if i % 3 == 0 and n >= 5:  # make it look like a TLS record header now and then
            data = bytes([rnd.choice((0x15, 0x16)), 0x03, rnd.randrange(5)]) + data[3:]
        r = parse_server_response(data)
        assert r.outcome in outcomes
        if data and data[0] not in (0x15, 0x16):
            assert r.outcome == ProbeOutcome.MALFORMED


def test_mutated_valid_messages_never_raise() -> None:
    rnd = random.Random(7)
    base = [
        fake_tls.hrr(0x11EC),
        fake_tls.server_hello_13(0x11EC, 1120),
        fake_tls.server_hello_legacy(0x0303, sentinel=True),
    ]
    for _ in range(2000):
        msg = bytearray(rnd.choice(base))
        for _ in range(rnd.randrange(1, 4)):
            msg[rnd.randrange(len(msg))] = rnd.randrange(256)
        parse_server_response(bytes(msg))  # must not raise


def test_parser_internal_bug_is_contained(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(message: bytes, result: object) -> None:
        raise ZeroDivisionError("bug")

    monkeypatch.setattr(tlswire, "_parse_server_hello", boom)
    r = parse_server_response(fake_tls.hrr(0x001D))
    assert r.outcome == ProbeOutcome.MALFORMED
    assert "ZeroDivisionError" in r.detail


# --------------------------------------------------------------------------- read_server_flight
@contextmanager
def _pair_send(
    chunks: list[bytes], delay: float = 0.02, close: bool = False
) -> Iterator[socket.socket]:
    """A connected socket whose peer writes ``chunks`` from a thread."""
    a, b = socket.socketpair()

    def writer() -> None:
        try:
            for chunk in chunks:
                b.sendall(chunk)
                time.sleep(delay)
            if close:
                b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    try:
        yield a
    finally:
        a.close()
        thread.join(timeout=2)
        b.close()


def test_read_flight_reassembles_chunks() -> None:
    msg = fake_tls.server_hello_13(0x11EC, 1120)
    with _pair_send([msg[:3], msg[3:200], msg[200:]]) as sock:
        assert read_server_flight(sock, 2.0) == msg


def test_read_flight_stops_at_alert_and_first_message() -> None:
    with _pair_send([fake_tls.alert(40) + b"trailing junk"]) as sock:
        data = read_server_flight(sock, 2.0)
    assert parse_server_response(data).alert == 40


def test_read_flight_stops_on_non_tls() -> None:
    with _pair_send([b"HTTP/1.1 400 Bad Request\r\n"]) as sock:
        start = time.monotonic()
        data = read_server_flight(sock, 3.0)
        assert time.monotonic() - start < 1.0
    assert parse_server_response(data).detail == "not TLS"


def test_read_flight_eof_returns_partial() -> None:
    msg = fake_tls.hrr(0x001D)
    with _pair_send([msg[:20]], close=True) as sock:
        data = read_server_flight(sock, 2.0)
    assert data == msg[:20]
    assert parse_server_response(data).outcome == ProbeOutcome.MALFORMED


def test_read_flight_times_out_on_silence() -> None:
    a, b = socket.socketpair()
    with a, b:
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            read_server_flight(a, 0.3)
        assert time.monotonic() - start < 1.0


def test_read_flight_is_bounded() -> None:
    # A handshake header claiming 16 MB, then a stream of maximum-size records.
    record = struct.pack(">BHH", 0x16, 0x0303, 16384) + b"\x02\xff\xff\xff" + b"\x00" * 16380
    more = struct.pack(">BHH", 0x16, 0x0303, 16384) + b"\x00" * 16384
    with _pair_send([record] + [more] * 10, delay=0.001) as sock:
        data = read_server_flight(sock, 2.0, max_bytes=40000)
    assert len(data) <= 40000
    assert parse_server_response(data).outcome == ProbeOutcome.MALFORMED
