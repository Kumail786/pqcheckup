"""Run one code scan in a separate process with hard time and memory limits (§8.3).

An uploaded zip is untrusted input. ``open_zip`` + ``scan_code`` + ``build_report`` therefore run
in a ``spawn`` child process, so a slow or memory-hungry archive cannot hold the server's GIL
(starving ``/healthz`` and every other request) or grow the server's memory:

* the parent kills the child at ``time_limit_s`` (wall clock) or when the app stops;
* on Linux the child caps its own address space (``RLIMIT_AS``); macOS does not enforce it;
* ``RLIMIT_CPU`` is a second, kernel-side stop just after the wall-clock limit.

The child answers with JSON over a one-way pipe (never pickle: the child has parsed untrusted
data, so its output is treated as data). Messages are ``["progress", text]`` (at most one per
second) and then exactly one result: ``["ok", report_json]``, ``["rejected", reason]``,
``["memory", ""]``, ``["too_large", ""]`` or ``["error", description]``. The parent re-parses the
report with :func:`pqcheckup.serialization.load_report` before storing it.
"""

from __future__ import annotations

import contextlib
import json
import multiprocessing
import signal
import sys
import threading
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass
from multiprocessing.connection import Connection
from pathlib import Path

from pqcheckup import serialization
from pqcheckup.errors import ArchiveRejected
from pqcheckup.models import CodeScanResult, ProgressFn, Report, ScanOptions
from pqcheckup.ports import ScannerPort

__all__ = [
    "MAX_RESULT_BYTES",
    "ChildOutcome",
    "run_code_scan",
    "run_isolated",
    "strip_snippets",
    "strip_source_text",
]

MAX_RESULT_BYTES = 16 * 2**20
PROGRESS_EVERY_S = 1.0
_POLL_S = 0.5
_CPU_GRACE_S = 5


@dataclass(frozen=True)
class ChildOutcome:
    """``kind``: ok, rejected, timeout, memory, too_large, interrupted or error."""

    kind: str
    report_json: str = ""
    detail: str = ""


def strip_source_text(obj: Report | CodeScanResult | None) -> None:
    """Web uploads keep no text copied from the uploaded files beyond what the report needs.

    Every finding loses its ``snippet`` (defence in depth over ``include_snippets=False``) and its
    ``evidence``: matched values such as config directive values, regex captures from source
    lines, dependency names and versions, PEM labels. They would otherwise be stored and served
    in ``report.json``. Titles, messages, paths, line numbers and key metadata
    (``CodeScanResult.key_material``) are kept.
    """
    if obj is None:
        return
    for finding in obj.findings:
        finding.snippet = None
        finding.evidence = {}
    if isinstance(obj, Report):
        strip_source_text(obj.code)


# Older name, kept for callers and tests that predate evidence stripping.
strip_snippets = strip_source_text


def run_code_scan(
    scanner: ScannerPort,
    zip_path: Path,
    label: str,
    options: ScanOptions,
    scan_id: str,
    progress: ProgressFn | None,
) -> Report:
    """The whole code pipeline for one upload (run in-process only in SYNC test mode)."""
    from pqcheckup.code import sources as code_sources

    with code_sources.open_zip(zip_path, label=label) as source:
        result = scanner.scan_code(source, options, progress)
    strip_source_text(result)
    report = scanner.build_report([], result, options, scan_id=scan_id)
    strip_source_text(report)
    return report


# --------------------------------------------------------------------------- child side
def _limit_resources(memory_bytes: int, cpu_s: int) -> None:
    try:
        import resource
    except ImportError:  # pragma: no cover - not on POSIX
        return
    limits = [(resource.RLIMIT_CPU, cpu_s, cpu_s + _CPU_GRACE_S)]
    if memory_bytes > 0 and sys.platform.startswith("linux"):
        limits.append((resource.RLIMIT_AS, memory_bytes, memory_bytes))
    for which, soft, hard in limits:
        if soft <= 0:
            continue
        _, current_hard = resource.getrlimit(which)
        if current_hard != resource.RLIM_INFINITY:
            soft, hard = min(soft, current_hard), min(hard, current_hard)
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(which, (soft, hard))


def _describe(exc: BaseException) -> str:
    """Exception type and code locations only: messages may quote the uploaded files."""
    frames = traceback.extract_tb(exc.__traceback__)[-6:]
    where = "; ".join(f"{Path(f.filename).name}:{f.lineno}" for f in frames)
    return f"{type(exc).__name__} at {where}"[:500]


def _send(conn: Connection, message: list[str]) -> None:
    conn.send_bytes(json.dumps(message).encode("utf-8"))


def _child_main(
    conn: Connection,
    scanner: ScannerPort,
    zip_path: str,
    label: str,
    options: ScanOptions,
    scan_id: str,
    memory_bytes: int,
    cpu_s: int,
) -> None:
    """Entry point of the child process (module-level so ``spawn`` can import it)."""
    last = [float("-inf")]

    def progress(message: str) -> None:
        now = time.monotonic()
        if now - last[0] >= PROGRESS_EVERY_S:
            last[0] = now
            with contextlib.suppress(Exception):  # progress must never break a scan
                _send(conn, ["progress", " ".join(str(message).split())[:200]])

    try:
        _limit_resources(memory_bytes, cpu_s)
        report = run_code_scan(scanner, Path(zip_path), label, options, scan_id, progress)
        text = serialization.dumps(report, indent=None)
        result = ["ok", text] if len(text) <= MAX_RESULT_BYTES else ["too_large", ""]
        del report, text
    except ArchiveRejected as exc:
        result = ["rejected", str(exc.reason)[:300]]
    except MemoryError:
        result = ["memory", ""]
    except BaseException as exc:
        result = ["error", _describe(exc)]
    try:
        try:
            _send(conn, result)
        except MemoryError:
            del result
            _send(conn, ["memory", ""])
    finally:
        conn.close()


# --------------------------------------------------------------------------- parent side
def _outcome_from_exit(exitcode: int | None) -> ChildOutcome:
    """The child died without answering."""
    if exitcode is not None and exitcode < 0:
        sig = -exitcode
        if sig == getattr(signal, "SIGXCPU", None):
            return ChildOutcome("timeout")
        if sig == getattr(signal, "SIGKILL", None):  # e.g. the kernel OOM killer
            return ChildOutcome("memory")
    return ChildOutcome("error", detail=f"child exited with code {exitcode}")


def run_isolated(
    scanner: ScannerPort,
    zip_path: Path,
    label: str,
    options: ScanOptions,
    scan_id: str,
    *,
    time_limit_s: float,
    memory_bytes: int,
    progress: Callable[[str], None] | None = None,
    cancel: threading.Event | None = None,
) -> ChildOutcome:
    """Run :func:`run_code_scan` in a ``spawn`` child; kill it at ``time_limit_s``.

    ``scanner`` must be picklable (``EngineScanner`` is). Never raises for problems inside the
    child; raises only if the child cannot be started.
    """
    from pqcheckup.web.security import log_ref  # parent only: keeps the child's imports small

    ctx = multiprocessing.get_context("spawn")
    receiver, sender = ctx.Pipe(duplex=False)
    proc = ctx.Process(
        target=_child_main,
        args=(
            sender,
            scanner,
            str(zip_path),
            label,
            options,
            scan_id,
            max(0, memory_bytes),
            int(time_limit_s) + 1,
        ),
        name=f"pqcheckup-code-{log_ref(scan_id)}",
        daemon=True,
    )
    try:
        proc.start()
    except BaseException:
        sender.close()
        receiver.close()
        raise
    sender.close()
    deadline = time.monotonic() + time_limit_s
    outcome: ChildOutcome | None = None
    try:
        while outcome is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                outcome = ChildOutcome("timeout")
                break
            if cancel is not None and cancel.is_set():
                outcome = ChildOutcome("interrupted")
                break
            if not receiver.poll(min(remaining, _POLL_S)):
                continue
            try:
                raw = receiver.recv_bytes(MAX_RESULT_BYTES + 4096)
            except EOFError:  # the child exited without a result
                break
            except OSError:  # larger than MAX_RESULT_BYTES
                outcome = ChildOutcome("too_large")
                break
            kind, value = json.loads(raw)
            if kind == "progress":
                if progress is not None:
                    progress(str(value))
                continue
            if kind == "ok":
                outcome = ChildOutcome("ok", report_json=str(value))
            else:
                outcome = ChildOutcome(str(kind), detail=str(value))
    finally:
        if proc.is_alive():
            proc.kill()
        proc.join(10)
        receiver.close()
    if outcome is None:
        outcome = _outcome_from_exit(proc.exitcode)
    with contextlib.suppress(ValueError):  # still running after kill + 10 s: leave it to the OS
        proc.close()
    return outcome
