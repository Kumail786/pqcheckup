"""Run ``openssl s_server`` (OpenSSL >= 3.5, from the conftest ``openssl_bin`` fixture) for tests.

    with openssl_server(openssl_bin, tmp_path, cert=pem_pair, args=["-groups", "X25519"]) as srv:
        probe_tls(srv.target(), options)

The server listens on 127.0.0.1 with ``-www``; it handles one connection at a time, which is fine
for the scanner (connections queue in the listen backlog). The helper waits for the ``ACCEPT``
line, keeps draining stdout so the process never blocks, and always terminates the process.
"""

from __future__ import annotations

import socket
import subprocess
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from pqcheckup.models import ResolvedTarget, TargetSpec

PemPair = tuple[bytes, bytes]


class ServerStartError(RuntimeError):
    """s_server exited or never printed ACCEPT (e.g. it refuses an option on this build)."""


@dataclass
class OpensslServer:
    port: int
    proc: subprocess.Popen[str]
    output: list[str] = field(default_factory=list)
    host: str = "localhost"

    def target(self) -> ResolvedTarget:
        return ResolvedTarget(self.host, "127.0.0.1", self.port, ("127.0.0.1",))

    def spec(self) -> TargetSpec:
        return TargetSpec(self.host, self.port)

    def log(self) -> str:
        return "".join(self.output[-50:])


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _drain(proc: subprocess.Popen[str], sink: list[str], ready: threading.Event) -> None:
    assert proc.stdout is not None
    for line in proc.stdout:
        sink.append(line)
        if line.startswith("ACCEPT"):
            ready.set()
    ready.set()  # process ended: unblock the waiter


def _stop(proc: subprocess.Popen[str], drain: threading.Thread) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    drain.join(timeout=5)
    if proc.stdout is not None:
        proc.stdout.close()


@contextmanager
def openssl_server(
    openssl_bin: str,
    workdir: Path,
    *,
    cert: PemPair,
    args: Sequence[str] = (),
    chain_pem: bytes | None = None,
    www: str = "-www",
    cwd: Path | None = None,
    startup_timeout: float = 10.0,
) -> Iterator[OpensslServer]:
    workdir.mkdir(parents=True, exist_ok=True)
    cert_file = workdir / "server-cert.pem"
    key_file = workdir / "server-key.pem"
    cert_file.write_bytes(cert[0])
    key_file.write_bytes(cert[1])
    extra: list[str] = []
    if chain_pem is not None:
        chain_file = workdir / "server-chain.pem"
        chain_file.write_bytes(chain_pem)
        extra += ["-cert_chain", str(chain_file)]
    last_error = ""
    for _ in range(3):  # the free-port pick can race; retry on a fresh port
        port = _free_port()
        cmd = [
            openssl_bin,
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-cert",
            str(cert_file),
            "-key",
            str(key_file),
            www,
            *extra,
            *args,
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            cwd=str(cwd or workdir),
        )
        output: list[str] = []
        ready = threading.Event()
        drain = threading.Thread(target=_drain, args=(proc, output, ready), daemon=True)
        drain.start()
        ready.wait(startup_timeout)
        if proc.poll() is None and any(line.startswith("ACCEPT") for line in output):
            server = OpensslServer(port=port, proc=proc, output=output)
            try:
                yield server
            finally:
                _stop(proc, drain)
            return
        _stop(proc, drain)
        last_error = "".join(output[-20:])
        time.sleep(0.1)
    raise ServerStartError(f"openssl s_server did not start: {last_error.strip()}")
