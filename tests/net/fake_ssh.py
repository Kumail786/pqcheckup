"""Scripted fake SSH server (IMPLEMENTATION_PLAN §9, row "ssh").

It can send pre-banner lines, a banner, a KEXINIT either right away or only after the client's
identification line, broken packets (length 0, 10 MB, garbage) or nothing at all. It records the
client's identification line and whether the client sent anything after it (it must not: the
scanner never sends a KEXINIT).
"""

from __future__ import annotations

import os
import socket
import struct
import threading
from dataclasses import dataclass, field
from types import TracebackType

from pqcheckup.models import ResolvedTarget

DEFAULT_KEX = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group14-sha256",
    "ext-info-s",
    "kex-strict-s-v00@openssh.com",
)
DEFAULT_HOSTKEYS = ("ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256")
DEFAULT_CIPHERS = ("chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr")
DEFAULT_MACS = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-256")


def name_list(names: tuple[str, ...] | list[str]) -> bytes:
    raw = ",".join(names).encode("ascii")
    return struct.pack(">I", len(raw)) + raw


def kexinit_payload(
    kex: tuple[str, ...] | list[str] = DEFAULT_KEX,
    host_keys: tuple[str, ...] | list[str] = DEFAULT_HOSTKEYS,
    ciphers: tuple[str, ...] | list[str] = DEFAULT_CIPHERS,
    macs: tuple[str, ...] | list[str] = DEFAULT_MACS,
) -> bytes:
    lists = [kex, host_keys, ciphers, ciphers, macs, macs, ("none",), ("none",), (), ()]
    return b"\x14" + os.urandom(16) + b"".join(name_list(list(x)) for x in lists) + b"\x00" * 5


def packet(payload: bytes) -> bytes:
    pad = 8 - ((5 + len(payload)) % 8)
    if pad < 4:
        pad += 8
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + os.urandom(pad)


@dataclass(frozen=True)
class SshBehavior:
    banner: bytes = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
    pre_banner: tuple[bytes, ...] = ()
    kexinit_after_client_banner: bool = False
    kex: tuple[str, ...] = DEFAULT_KEX
    host_keys: tuple[str, ...] = DEFAULT_HOSTKEYS
    ignore_packets: int = 0
    packet_override: bytes | None = None  # sent instead of the KEXINIT packet
    raw: bytes | None = None  # sent instead of banner + KEXINIT
    silent: bool = False


@dataclass
class SshRecord:
    client_ident: bytes | None = None
    extra_from_client: bytes = b""
    events: list[str] = field(default_factory=list)


class FakeSshServer:
    def __init__(self, behavior: SshBehavior) -> None:
        self.behavior = behavior
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self.records: list[SshRecord] = []
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

    def __enter__(self) -> FakeSshServer:
        self._accept_thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._stop.set()
        self._accept_thread.join(timeout=2)
        self._sock.close()
        for t in self._threads:
            t.join(timeout=3)

    def target(self) -> ResolvedTarget:
        return ResolvedTarget("ssh.fake.test", "127.0.0.1", 443, ("127.0.0.1",))

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            record = SshRecord()
            self.records.append(record)
            t = threading.Thread(target=self._serve, args=(conn, record), daemon=True)
            self._threads.append(t)
            t.start()

    def _read_ident(self, conn: socket.socket, record: SshRecord) -> None:
        """Block until the client's identification line arrives (or it closes / we stop)."""
        buf = b""
        conn.settimeout(0.2)
        while True:
            try:
                chunk = conn.recv(4096)
            except TimeoutError:
                # Stop only when idle, so bytes the client already sent are never dropped.
                if self._stop.is_set():
                    return
                continue
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
            if b"\n" in buf:
                line, _, rest = buf.partition(b"\n")
                record.client_ident = line + b"\n"
                record.extra_from_client += rest
                return

    def _serve(self, conn: socket.socket, record: SshRecord) -> None:
        b = self.behavior
        try:
            if b.silent:
                self._drain(conn, record)
                return
            if b.raw is not None:
                conn.sendall(b.raw)
                self._drain(conn, record)
                return
            for line in b.pre_banner:
                conn.sendall(line + b"\r\n")
            conn.sendall(b.banner + b"\r\n")
            record.events.append("banner")
            if b.kexinit_after_client_banner:
                self._read_ident(conn, record)
                record.events.append("got-ident")
            for _ in range(b.ignore_packets):
                conn.sendall(packet(b"\x02" + struct.pack(">I", 4) + b"junk"))
            if b.packet_override is not None:
                conn.sendall(b.packet_override)
            else:
                conn.sendall(packet(kexinit_payload(kex=b.kex, host_keys=b.host_keys)))
            record.events.append("kexinit")
            self._drain(conn, record)
        except OSError:
            pass
        finally:
            conn.close()

    def _drain(self, conn: socket.socket, record: SshRecord) -> None:
        """Read whatever the client sends until it closes (records the ident + extras)."""
        conn.settimeout(0.2)
        buf = b""
        while True:
            try:
                chunk = conn.recv(4096)
            except TimeoutError:
                # Stop only when idle: the scan can finish (and __exit__ set _stop) before this
                # thread reaches its first recv, and the client's ident must still be recorded.
                if self._stop.is_set():
                    break
                continue
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
        if record.client_ident is None and b"\n" in buf:
            line, _, rest = buf.partition(b"\n")
            record.client_ident = line + b"\n"
            record.extra_from_client += rest
        elif record.client_ident is not None or buf:
            record.extra_from_client += buf
