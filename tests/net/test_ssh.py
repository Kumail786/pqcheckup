"""SSH banner + KEXINIT reader against a scripted fake server (IMPLEMENTATION_PLAN §9)."""

from __future__ import annotations

import struct
import time

import pytest

from pqcheckup import constants
from pqcheckup.models import ResolvedTarget, ScanOptions, SshResult
from pqcheckup.net.ssh import classify_kex, parse_banner, parse_kexinit, scan_ssh
from tests.net.fake_ssh import (
    DEFAULT_KEX,
    FakeSshServer,
    SshBehavior,
    kexinit_payload,
    packet,
)

TIMEOUT = 1.0


def _scan(behavior: SshBehavior, **opts: object) -> tuple[SshResult, FakeSshServer, float]:
    options = ScanOptions(timeout_s=TIMEOUT, **opts)  # type: ignore[arg-type]
    with FakeSshServer(behavior) as srv:
        start = time.monotonic()
        result = scan_ssh(srv.target(), options, port=srv.port)
        elapsed = time.monotonic() - start
    return result, srv, elapsed


def test_parses_lists_exactly_and_never_sends_kexinit() -> None:
    result, srv, _ = _scan(SshBehavior())
    assert result.error is None
    assert result.reachable
    assert result.banner == "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
    assert (result.software, result.software_version, result.os_hint) == (
        "openssh",
        "9.6p1",
        "ubuntu",
    )
    assert result.kex_algorithms == list(DEFAULT_KEX)
    assert result.host_key_algorithms == [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ]
    assert result.ciphers_c2s[0] == "chacha20-poly1305@openssh.com"
    assert result.macs_c2s == ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]
    assert result.pq_kex == [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    ]
    assert result.pq_kex_first is True
    assert result.weak_kex == [] and result.weak_host_keys == []
    record = srv.records[0]
    assert record.client_ident == (constants.DEFAULT_SSH_IDENT + "\r\n").encode()
    assert record.extra_from_client == b""  # we never send our own KEXINIT


def test_pre_banner_lines_are_skipped() -> None:
    behavior = SshBehavior(pre_banner=(b"Welcome to the jump host", b"", b"Authorized use only"))
    result, _, _ = _scan(behavior)
    assert result.error is None
    assert result.banner == "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"


def test_kexinit_only_after_client_banner() -> None:
    result, srv, _ = _scan(SshBehavior(kexinit_after_client_banner=True))
    assert result.error is None
    assert result.pq_kex_first
    assert srv.records[0].events == ["banner", "got-ident", "kexinit"]


def test_ignore_packets_before_kexinit() -> None:
    result, _, _ = _scan(SshBehavior(ignore_packets=2))
    assert result.error is None and result.kex_algorithms == list(DEFAULT_KEX)


def test_pseudo_names_ignored_and_weak_algorithms_flagged() -> None:
    kex = (
        "ext-info-s",
        "kex-strict-s-v00@openssh.com",
        "curve25519-sha256",
        "mlkem768x25519-sha256",
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
    )
    result, _, _ = _scan(SshBehavior(kex=kex, host_keys=("ssh-rsa", "ssh-dss", "ssh-ed25519")))
    assert result.kex_algorithms == list(kex)  # raw list is kept
    assert result.pq_kex == ["mlkem768x25519-sha256"]
    assert result.pq_kex_first is False  # first non-pseudo entry is curve25519
    assert result.weak_kex == ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"]
    assert result.weak_host_keys == ["ssh-rsa", "ssh-dss"]


def test_github_style_banner() -> None:
    result, _, _ = _scan(SshBehavior(banner=b"SSH-2.0-91c8027f"))
    assert result.error is None
    assert result.software is None and result.software_version is None and result.os_hint is None


@pytest.mark.parametrize(
    ("override", "fragment"),
    [
        (b"\x00\x00\x00\x00\x00", "invalid SSH packet length 0"),
        (struct.pack(">IB", 10 * 1024 * 1024, 4) + b"\x00" * 64, "invalid SSH packet length"),
        (struct.pack(">IB", 12, 200) + b"\x00" * 11, "invalid SSH padding length"),
        (packet(b"\x15" + b"\x00" * 20), "expected KEXINIT"),
        (packet(b"\x14" + b"\x00" * 10), "malformed KEXINIT"),
        (packet(b"\x14" + b"\x00" * 16 + struct.pack(">I", 99999)), "malformed KEXINIT"),
    ],
)
def test_bad_packets_give_error_not_exception(override: bytes, fragment: str) -> None:
    result, _, elapsed = _scan(SshBehavior(packet_override=override))
    assert result.reachable
    assert result.error is not None and fragment in result.error
    assert result.kex_algorithms == []
    assert elapsed < TIMEOUT + 1.0


def test_garbage_instead_of_banner() -> None:
    result, _, elapsed = _scan(SshBehavior(raw=bytes(range(256)) * 8))
    assert result.error is not None and "identification line" in result.error
    assert elapsed < TIMEOUT + 1.0


def test_too_many_pre_banner_lines() -> None:
    behavior = SshBehavior(pre_banner=tuple(b"line %d" % i for i in range(25)))
    result, _, _ = _scan(behavior)
    assert result.error is not None and "first 20 lines" in result.error


def test_ssh1_only_server() -> None:
    result, _, _ = _scan(SshBehavior(banner=b"SSH-1.5-OldServer"))
    assert result.error == "server does not offer SSH protocol 2"
    assert result.banner == "SSH-1.5-OldServer"


@pytest.mark.parametrize(
    "behavior", [SshBehavior(silent=True), SshBehavior(packet_override=b"\x00\x00\x01")]
)
def test_silence_times_out_within_budget(behavior: SshBehavior) -> None:
    result, _, elapsed = _scan(behavior)
    assert result.reachable
    assert result.error is not None and "timed out" in result.error
    assert elapsed < TIMEOUT + 1.0


def test_closed_port_is_unreachable(free_port: int) -> None:
    target = ResolvedTarget("ssh.fake.test", "127.0.0.1", 443, ("127.0.0.1",))
    result = scan_ssh(target, ScanOptions(timeout_s=TIMEOUT), port=free_port)
    assert not result.reachable
    assert result.error is not None and "connection refused" in result.error
    assert result.port == free_port


def test_custom_ident_is_sent_and_bad_ident_falls_back() -> None:
    _, srv, _ = _scan(SshBehavior(), ssh_ident="SSH-2.0-pqcheckup_test")
    assert srv.records[0].client_ident == b"SSH-2.0-pqcheckup_test\r\n"
    _, srv2, _ = _scan(SshBehavior(), ssh_ident="SSH-2.0-evil\r\nINJECT")
    assert srv2.records[0].client_ident == (constants.DEFAULT_SSH_IDENT + "\r\n").encode()


# --------------------------------------------------------------------------- pure helpers
@pytest.mark.parametrize(
    ("banner", "expected"),
    [
        ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", ("openssh", "9.6p1", "ubuntu")),
        ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", ("openssh", "9.2p1", "debian")),
        ("SSH-2.0-OpenSSH_10.0", ("openssh", "10.0", None)),
        ("SSH-2.0-OpenSSH_for_Windows_9.5", ("openssh", "9.5", "windows")),
        ("SSH-2.0-dropbear_2022.83", ("dropbear", "2022.83", None)),
        ("SSH-2.0-91c8027f", (None, None, None)),
    ],
)
def test_parse_banner(banner: str, expected: tuple[str | None, ...]) -> None:
    assert parse_banner(banner) == expected


def test_parse_kexinit_bounds() -> None:
    lists = parse_kexinit(kexinit_payload())
    assert len(lists) == 10 and lists[0] == list(DEFAULT_KEX)
    with pytest.raises(ValueError):
        parse_kexinit(b"")
    with pytest.raises(ValueError):
        parse_kexinit(b"\x14" + b"\x00" * 16 + struct.pack(">I", 2**31))


def test_classify_on_empty_lists() -> None:
    result = SshResult(reachable=True, port=22)
    classify_kex(result)
    assert result.pq_kex == [] and result.pq_kex_first is False
