"""SSH identification + KEXINIT reader (IMPLEMENTATION_PLAN §5.5, probe #19).

We read the server's identification line, send our own (``options.ssh_ident``), read the
server's unencrypted SSH_MSG_KEXINIT and close. We never send a KEXINIT, so no key exchange and no
authentication ever starts. Every read is bounded (20 pre-banner lines of ≤255 bytes; packets of
5-35,000 bytes) and the whole exchange is limited by one deadline.
"""

from __future__ import annotations

import re
import socket
import time

from pqcheckup import constants
from pqcheckup.models import ResolvedTarget, ScanOptions, SshResult
from pqcheckup.net.connect import (
    ConnectionGate,
    SocketWatchdog,
    describe_socket_error,
    open_tcp,
)

__all__ = [
    "MAX_LINE",
    "MAX_PACKET",
    "MAX_PRE_BANNER_LINES",
    "classify_kex",
    "parse_banner",
    "parse_kexinit",
    "scan_ssh",
]

MAX_PRE_BANNER_LINES = 20
MAX_LINE = 255
MIN_PACKET = 5
MAX_PACKET = 35_000
MAX_SKIPPED_PACKETS = 4
MAX_NAMES = 200
MAX_NAME_LEN = 128
SSH_MSG_IGNORE = 2
SSH_MSG_DEBUG = 4
SSH_MSG_KEXINIT = 20
_PRINTABLE = re.compile(r"[^\x20-\x7e]")
_OPENSSH = re.compile(r"OpenSSH_(?:for_Windows_)?(\d+\.\d+)(p\d+)?")
_DROPBEAR = re.compile(r"dropbear_(\S+)", re.IGNORECASE)
_IDENT_OK = re.compile(r"^SSH-2\.0-[\x21-\x2c\x2e-\x7e]{1,64}(?: [\x20-\x7e]{0,180})?$")


class SshProtocolError(Exception):
    """The peer did not behave like an SSH server (bad banner, bad packet, ...)."""


class _Stream:
    """Buffered reader with one overall deadline (no unbounded reads)."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self.sock = sock
        self.deadline = deadline
        self.buf = bytearray()

    def _fill(self, want: int) -> None:
        while len(self.buf) < want:
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("ssh read deadline")
            self.sock.settimeout(left)
            chunk = self.sock.recv(min(65536, max(want - len(self.buf), 4096)))
            if not chunk:
                raise SshProtocolError("connection closed by server")
            self.buf += chunk

    def read_line(self, limit: int) -> bytes:
        """One line without CR/LF; ``SshProtocolError`` if longer than ``limit`` bytes."""
        while True:
            nl = self.buf.find(b"\n", 0, limit)
            if nl >= 0:
                line = bytes(self.buf[:nl])
                del self.buf[: nl + 1]
                return line.rstrip(b"\r")
            if len(self.buf) >= limit:
                raise SshProtocolError(f"identification line longer than {limit} bytes")
            self._fill(len(self.buf) + 1)

    def read_exact(self, n: int) -> bytes:
        self._fill(n)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


def _clean(text: bytes, limit: int = MAX_LINE) -> str:
    return _PRINTABLE.sub("?", text.decode("ascii", errors="replace"))[:limit]


def parse_banner(line: str) -> tuple[str | None, str | None, str | None]:
    """(software, software_version, os_hint) from an identification line.

    ``OpenSSH_9.6p1 Ubuntu-3ubuntu13`` -> ("openssh", "9.6p1", "ubuntu"); ``dropbear_2022.83`` ->
    ("dropbear", "2022.83", None); anything else (e.g. GitHub's ``SSH-2.0-91c8027f``) -> None.
    """
    software: str | None = None
    version: str | None = None
    os_hint: str | None = None
    if match := _OPENSSH.search(line):
        software, version = "openssh", match.group(1) + (match.group(2) or "")
    elif match := _DROPBEAR.search(line):
        software, version = "dropbear", match.group(1)
    _, _, comment = line.partition(" ")
    comment = comment.lower()
    if "ubuntu" in comment:
        os_hint = "ubuntu"
    elif "debian" in comment or "raspbian" in comment:
        os_hint = "debian"
    elif "for_windows" in line.lower():
        os_hint = "windows"
    return software, version, os_hint


def parse_kexinit(payload: bytes) -> list[list[str]]:
    """The 10 name-lists of an SSH_MSG_KEXINIT payload (cookie skipped). Raises ``ValueError``."""
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise ValueError("not a KEXINIT message")
    pos = 1 + 16
    if pos > len(payload):
        raise ValueError("truncated KEXINIT cookie")
    lists: list[list[str]] = []
    for index in range(10):
        if pos + 4 > len(payload):
            raise ValueError(f"truncated KEXINIT name-list {index}")
        length = int.from_bytes(payload[pos : pos + 4], "big")
        pos += 4
        if length > len(payload) - pos:
            raise ValueError(f"KEXINIT name-list {index} overruns the packet")
        raw = payload[pos : pos + length]
        pos += length
        names = [_clean(name, MAX_NAME_LEN) for name in raw.split(b",") if name.strip()]
        lists.append(names[:MAX_NAMES])
    return lists


def classify_kex(result: SshResult) -> None:
    """Fill ``pq_kex``, ``pq_kex_first``, ``weak_kex`` and ``weak_host_keys`` in place."""
    real = [k for k in result.kex_algorithms if k not in constants.SSH_PSEUDO_KEX]
    result.pq_kex = [k for k in real if k in constants.SSH_PQ_KEX]
    result.pq_kex_first = bool(real) and real[0] in constants.SSH_PQ_KEX
    weak = constants.SSH_WEAK_KEX_HIGH | constants.SSH_WEAK_KEX_MEDIUM
    result.weak_kex = [k for k in real if k in weak]
    weak_hk = constants.SSH_WEAK_HOSTKEY_HIGH | constants.SSH_WEAK_HOSTKEY_MEDIUM
    result.weak_host_keys = [h for h in result.host_key_algorithms if h in weak_hk]


def _our_ident(options: ScanOptions) -> bytes:
    ident = options.ssh_ident
    if not isinstance(ident, str) or not _IDENT_OK.match(ident):
        ident = constants.DEFAULT_SSH_IDENT
    return (ident + "\r\n").encode("ascii")


def _read_kexinit(stream: _Stream) -> bytes:
    for _ in range(MAX_SKIPPED_PACKETS + 1):
        header = stream.read_exact(5)
        packet_length = int.from_bytes(header[:4], "big")
        padding_length = header[4]
        if not MIN_PACKET <= packet_length <= MAX_PACKET:
            raise SshProtocolError(f"invalid SSH packet length {packet_length}")
        payload_length = packet_length - padding_length - 1
        if payload_length < 1:
            raise SshProtocolError(f"invalid SSH padding length {padding_length}")
        rest = stream.read_exact(packet_length - 1)
        payload = rest[:payload_length]
        if payload[0] in (SSH_MSG_IGNORE, SSH_MSG_DEBUG):
            continue
        if payload[0] != SSH_MSG_KEXINIT:
            raise SshProtocolError(f"expected KEXINIT (20), got message type {payload[0]}")
        return payload
    raise SshProtocolError("no KEXINIT after several packets")


def scan_ssh(
    target: ResolvedTarget,
    options: ScanOptions,
    *,
    gate: ConnectionGate | None = None,
    port: int | None = None,
) -> SshResult:
    """Read the SSH banner and KEXINIT of ``target`` on ``options.ssh_port``. Never raises."""
    dest_port = options.ssh_port if port is None else port
    result = SshResult(reachable=False, port=dest_port)
    gate = gate or ConnectionGate(options.max_parallel)
    try:
        with gate.slot() as left:
            timeout = min(options.timeout_s, left)
            deadline = time.monotonic() + timeout
            try:
                sock = open_tcp(target, timeout, options.ip_policy, port=dest_port)
            except Exception as exc:
                result.error = (
                    f"could not connect to {target.ip}:{dest_port}: {describe_socket_error(exc)}"
                )
                return result
            result.reachable = True
            try:
                with SocketWatchdog(sock, deadline) as watchdog:
                    try:
                        _exchange(sock, deadline, options, result)
                    except TimeoutError:
                        result.error = f"timed out after {timeout:.1f} s ({_stage(result)})"
                    except SshProtocolError as exc:
                        result.error = (
                            str(exc)
                            if not watchdog.fired
                            else (f"timed out after {timeout:.1f} s ({_stage(result)})")
                        )
                    except ValueError as exc:
                        result.error = f"malformed KEXINIT: {exc}"
                    except OSError as exc:
                        result.error = (
                            f"timed out after {timeout:.1f} s ({_stage(result)})"
                            if watchdog.fired
                            else describe_socket_error(exc)
                        )
            finally:
                sock.close()
    except Exception as exc:  # budget spent or an unexpected bug: report, never raise
        result.error = result.error or f"ssh: {describe_socket_error(exc)}"
    return result


def _stage(result: SshResult) -> str:
    return "waiting for KEXINIT" if result.banner else "waiting for the SSH banner"


def _exchange(sock: socket.socket, deadline: float, options: ScanOptions, res: SshResult) -> None:
    stream = _Stream(sock, deadline)
    banner: bytes | None = None
    for _ in range(MAX_PRE_BANNER_LINES):
        line = stream.read_line(MAX_LINE)
        if line.startswith(b"SSH-"):
            banner = line
            break
    if banner is None:
        raise SshProtocolError(
            f"no SSH identification line in the first {MAX_PRE_BANNER_LINES} lines"
        )
    text = _clean(banner)
    res.banner = text
    res.software, res.software_version, res.os_hint = parse_banner(text)
    if not (text.startswith("SSH-2.0-") or text.startswith("SSH-1.99-")):
        raise SshProtocolError("server does not offer SSH protocol 2")
    sock.settimeout(max(0.05, deadline - time.monotonic()))
    sock.sendall(_our_ident(options))
    payload = _read_kexinit(stream)
    lists = parse_kexinit(payload)
    res.kex_algorithms = lists[0]
    res.host_key_algorithms = lists[1]
    res.ciphers_c2s = lists[2]
    res.macs_c2s = lists[4]
    classify_kex(res)
