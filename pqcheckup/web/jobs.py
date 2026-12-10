"""Background scan jobs (IMPLEMENTATION_PLAN.md §8.3).

``JobManager`` owns a ``ThreadPoolExecutor(PQCHECKUP_WORKERS)`` (started in the FastAPI lifespan, or
lazily on first use), the queue cap, the 1-hour result cache with in-flight dedupe, the code-upload
jobs and the cleanup thread. ``PQCHECKUP_SYNC_JOBS=1`` runs jobs inline (tests only).

``ScannerPort`` is the frozen seam to the engine (``pqcheckup.ports``); :class:`EngineScanner` is
the default implementation and resolves every engine function through its module at call time, so
tests and the integration phase can patch them.

Times: a row's ``created_at`` is when its handshakes were first requested and ``finished_at`` when
they completed. A re-filtered or cache-reused row copies both from the row it was built from, so
it expires with that row and can never look like a fresh scan. The 1-hour cache also checks the
handshake time stored in ``raw_json`` (``EndpointResult.scanned_at``).

Logs never contain a result id (ids are secret links), only :func:`log_ref` of it.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import secrets
import shutil
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from pqcheckup import serialization
from pqcheckup.code.sources import CodeSource
from pqcheckup.constants import FRAMEWORKS
from pqcheckup.errors import ArchiveRejected, BlockedAddress, InvalidTarget, ResolutionError
from pqcheckup.models import (
    CodeScanResult,
    EndpointResult,
    IpPolicy,
    ProgressFn,
    Report,
    ScanOptions,
    TargetSpec,
)
from pqcheckup.ports import ScannerPort
from pqcheckup.web import notify
from pqcheckup.web.config import Settings
from pqcheckup.web.db import Database, GraphRow, ScanRow, WatchRow, iso_at, parse_iso
from pqcheckup.web.isolation import ChildOutcome, run_code_scan, run_isolated, strip_source_text
from pqcheckup.web.security import log_ref

if TYPE_CHECKING:
    from pqcheckup.net.graph import ConnectionGraph

__all__ = [
    "EVENT_REF_RETENTION_S",
    "IP_HASH_RETENTION_S",
    "UPLOAD_PREFIX",
    "Busy",
    "EngineScanner",
    "JobManager",
    "ScannerPort",
    "Submitted",
    "new_scan_id",
]

log = logging.getLogger("pqcheckup.web.jobs")

UPLOAD_PREFIX = "pqcheckup-up-"
UPLOAD_MAX_AGE_S = 600.0
OPTOUT_TOKEN_TTL_S = 48 * 3600.0
PROGRESS_INTERVAL_S = 1.0
CODE_DEADLINE_S = 120.0
MAX_PROGRESS_LEN = 200
# Privacy promises: IP hashes and the result link of a usage event are kept for 24 hours.
IP_HASH_RETENTION_S = 24 * 3600.0
EVENT_REF_RETENTION_S = 24 * 3600.0

MSG_BLOCKED = (
    "This name points to a private or reserved address, so we did not scan it. "
    "Post-Quantum Checkup only checks public websites."
)
MSG_UNRESOLVED = "We could not find that domain in DNS. Check the spelling and try again."
MSG_TIMEOUT = "The scan took longer than {s} seconds, so we stopped it. Please try again later."
MSG_INTERNAL = "Something went wrong while scanning. Please try again in a few minutes."
MSG_BUSY = "Post-Quantum Checkup is busy right now. Please try again in a minute."
MSG_CODE_TIMEOUT = (
    "This upload took too long to check, so we stopped. "
    "Try a smaller zip with just your source code and configs."
)
MSG_CODE_MEMORY = (
    "This upload needed too much memory to check, so we stopped. "
    "Try a smaller zip with just your source code and configs."
)
MSG_CODE_TOO_LARGE = (
    "This upload produced too many results to show. "
    "Try a smaller zip, or leave out tests and vendored folders."
)
MSG_INTERRUPTED = "interrupted, please rescan"


def _split_target(target: str) -> tuple[str, int]:
    host, _, port = target.rpartition(":")
    return (host or target), (int(port) if port.isdigit() else 443)


def new_scan_id() -> str:
    """128 random bits, URL-safe: 22 characters matching ``^[A-Za-z0-9_-]{22}$``.

    Never starts with ``-``: a command line reads that as an option, so
    ``pqcheckup-admin results delete <id>`` failed for about 1 id in 64.
    """
    while True:
        scan_id = secrets.token_urlsafe(16)
        if not scan_id.startswith("-"):
            return scan_id


class Busy(Exception):
    """Queued + running jobs reached ``PQCHECKUP_MAX_QUEUE`` (HTTP 503)."""


@dataclass(frozen=True)
class Submitted:
    scan_id: str
    outcome: str  # "new" | "cache" | "inflight"


class EngineScanner:
    """Default :class:`ScannerPort`: delegates to the engine modules (A, B, C)."""

    def scan_endpoint(
        self, spec: TargetSpec, options: ScanOptions, progress: ProgressFn | None
    ) -> EndpointResult:
        from pqcheckup.net import scan as net_scan

        return net_scan.scan_endpoint(spec, options, progress)

    def scan_code(
        self, source: CodeSource, options: ScanOptions, progress: ProgressFn | None
    ) -> CodeScanResult:
        from pqcheckup.code import engine as code_engine

        return code_engine.scan_code(source, options, progress)

    def build_report(
        self,
        endpoints: Sequence[EndpointResult],
        code: CodeScanResult | None,
        options: ScanOptions,
        *,
        scan_id: str,
    ) -> Report:
        from pqcheckup.risk import engine as risk_engine

        return risk_engine.build_report(endpoints, code, options, scan_id=scan_id)

    def connection_graph(
        self, target: str, options: ScanOptions, *, max_origins: int
    ) -> ConnectionGraph:
        from pqcheckup.net.graph import scan_connection_graph

        return scan_connection_graph(target, options, max_origins=max_origins)


class _ThrottledProgress:
    """Progress callback writing to the DB at most once per ``interval`` seconds."""

    def __init__(
        self, db: Database, scan_id: str, clock: Callable[[], float], interval: float
    ) -> None:
        self._db = db
        self._scan_id = scan_id
        self._clock = clock
        self._interval = interval
        self._last = float("-inf")
        self._lock = threading.Lock()
        self._closed = False

    def __call__(self, message: str) -> None:
        text = " ".join(str(message).split())[:MAX_PROGRESS_LEN]
        with self._lock:
            if self._closed:
                return
            now = self._clock()
            if now - self._last < self._interval:
                return
            self._last = now
        try:
            self._db.set_progress(self._scan_id, text)
        except Exception:  # progress must never break a scan
            log.debug("progress write failed", exc_info=True)

    def close(self) -> None:
        with self._lock:
            self._closed = True


def _blocked_error(ep: EndpointResult) -> bool:
    text = (ep.error or "").lower()
    return text.startswith("blocked") or "private or reserved" in text


def handshake_time(row: ScanRow) -> str | None:
    """``scanned_at`` of the endpoint result stored in ``row.raw_json`` (``None`` if unreadable)."""
    if row.raw_json is None:
        return None
    try:
        value = json.loads(row.raw_json).get("scanned_at")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str) and value else None


def frameworks_label(frameworks: Sequence[str]) -> tuple[str, ...]:
    """Validated framework tuple for ``ScanOptions`` (``("all",)`` when nothing chosen)."""
    chosen = tuple(f for f in FRAMEWORKS if f in set(frameworks))
    return chosen or ("all",)


class JobManager:
    """Runs endpoint and code scans; see the module docstring."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        scanner: ScannerPort,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.settings = settings
        self.db = db
        self.scanner = scanner
        self.clock = clock
        self._executor: ThreadPoolExecutor | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._cleanup_thread: threading.Thread | None = None
        self._active_uploads: set[str] = set()
        self._started = False

    def _event(self, event_type: str, ref: str) -> None:
        """Usage counter; never allowed to break or strand a job."""
        try:
            self.db.add_event(event_type, ref, iso_at(self.clock()))
        except Exception:
            log.warning("could not record %s event", event_type, exc_info=True)

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        """Recover interrupted rows, sweep stale uploads, start workers and the cleanup thread."""
        with self._lock:
            if self._started:
                return
            self._started = True
            self._stop.clear()
        recovered = self.db.recover_interrupted(iso_at(self.clock()))
        recovered += self.db.recover_interrupted_graphs(iso_at(self.clock()))
        if recovered:
            log.warning("marked %d interrupted scan(s) as errors", recovered)
        self.sweep_uploads()
        self._ensure_executor()
        if self.settings.cleanup_interval_s > 0:
            self._cleanup_thread = threading.Thread(
                target=self._cleanup_loop, name="pqcheckup-cleanup", daemon=True
            )
            self._cleanup_thread.start()

    def stop(self, wait: bool = True) -> None:
        self._stop.set()
        with self._lock:
            executor, self._executor = self._executor, None
            self._started = False
        if executor is not None:
            executor.shutdown(wait=wait, cancel_futures=not wait)
        thread, self._cleanup_thread = self._cleanup_thread, None
        if thread is not None and wait:
            thread.join(timeout=5)

    @property
    def worker_count(self) -> int:
        return 0 if self.settings.sync_jobs else self.settings.workers

    def _ensure_executor(self) -> ThreadPoolExecutor | None:
        if self.settings.sync_jobs:
            return None
        with self._lock:
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=self.settings.workers, thread_name_prefix="pqcheckup-job"
                )
            return self._executor

    def _dispatch(self, fn: Callable[..., None], *args: object) -> None:
        executor = self._ensure_executor()
        if executor is None:
            fn(*args)
        else:
            executor.submit(fn, *args)

    # ------------------------------------------------------------------ options
    def endpoint_options(
        self,
        spec: TargetSpec,
        *,
        ssh: bool,
        frameworks: Sequence[str],
        shelf_life_years: float | None,
    ) -> ScanOptions:
        policy = IpPolicy.ANY if self.settings.allow_private_targets else IpPolicy.PUBLIC_ONLY
        return ScanOptions(
            tls_port=spec.port,
            ssh=ssh,
            ip_policy=policy,
            user_agent=self.settings.user_agent,
            include_snippets=False,
            frameworks=frameworks_label(frameworks),
            shelf_life_years=shelf_life_years,
        )

    def code_options(self) -> ScanOptions:
        return ScanOptions(
            ip_policy=IpPolicy.PUBLIC_ONLY,
            user_agent=self.settings.user_agent,
            include_snippets=False,
            code_deadline_s=CODE_DEADLINE_S,
        )

    # ------------------------------------------------------------------ endpoint scans
    def find_reusable(self, spec: TargetSpec, ssh: bool) -> tuple[str, ScanRow] | None:
        """``("inflight", row)`` for a queued/running scan, ``("cache", row)`` for a recent one.

        "Recent" means the handshakes themselves ran within the cache TTL: re-filtered rows keep
        the original times, and the stored ``scanned_at`` is checked too.
        """
        target = f"{spec.host}:{spec.port}"
        inflight = self.db.find_inflight(target, ssh)
        if inflight is not None:
            return "inflight", inflight
        if self.settings.cache_ttl_s > 0:
            since = iso_at(self.clock() - self.settings.cache_ttl_s)
            cached = self.db.find_cached(target, ssh, since)
            if cached is not None:
                scanned = handshake_time(cached)
                if scanned is not None and scanned >= since:
                    return "cache", cached
        return None

    def rebuild_from_cache(
        self, source: ScanRow, options: ScanOptions, *, requester_hash: str
    ) -> str:
        """New result row whose report is rebuilt from ``source.raw_json`` with ``options``.

        Pure computation: the network is never touched. The new row keeps ``source``'s
        ``created_at`` and ``finished_at``: it expires with the original (retention is never
        extended) and it is never newer cache than the handshakes it holds. The requester's IP
        hash is stored only while the row is younger than 24 hours.
        """
        if source.raw_json is None:
            raise ValueError("cached scan has no raw result")
        scan_id = new_scan_id()
        created_at = source.created_at
        finished_at = source.finished_at or source.created_at
        if parse_iso(created_at) < self.clock() - IP_HASH_RETENTION_S:
            requester_hash = ""
        self.db.create_scan(
            scan_id=scan_id,
            kind="endpoint",
            target=source.target,
            ssh=source.ssh,
            options_json=serialization.dumps(options, indent=None),
            requester_hash=requester_hash,
            created_at=created_at,
            state="running",
        )
        try:
            ep = serialization.load_endpoint(source.raw_json)
            report = self.scanner.build_report([ep], None, options, scan_id=scan_id)
            self.db.finish_scan(
                scan_id,
                raw_json=source.raw_json,
                report_json=serialization.dumps(report, indent=None),
                grade=report.summary.overall_grade.value,
                finished_at=finished_at,
            )
        except Exception:
            log.exception("report rebuild failed for result %s", log_ref(scan_id))
            self.db.fail_scan(scan_id, MSG_INTERNAL, finished_at)
        self._event("scan_created", scan_id)
        return scan_id

    def submit_endpoint(
        self, spec: TargetSpec, options: ScanOptions, *, ssh: bool, requester_hash: str
    ) -> str:
        """Queue a fresh endpoint scan. Raises :class:`Busy` when the queue is full."""
        scan_id = new_scan_id()
        now = iso_at(self.clock())
        with self._lock, self.db.transaction() as conn:
            if self.db.count_active(conn) >= self.settings.max_queue:
                raise Busy(MSG_BUSY)
            self.db.create_scan(
                scan_id=scan_id,
                kind="endpoint",
                target=f"{spec.host}:{spec.port}",
                ssh=ssh,
                options_json=serialization.dumps(options, indent=None),
                requester_hash=requester_hash,
                created_at=now,
                conn=conn,
            )
        self._event("scan_created", scan_id)
        try:
            self._dispatch(self._run_endpoint, scan_id, spec, options)
        except RuntimeError:  # executor shut down
            self.db.fail_scan(scan_id, MSG_BUSY, iso_at(self.clock()))
            raise Busy(MSG_BUSY) from None
        except BaseException:
            self._fail_quietly(scan_id, MSG_INTERNAL)
            raise
        return scan_id

    def _run_endpoint(self, scan_id: str, spec: TargetSpec, options: ScanOptions) -> None:
        progress = _ThrottledProgress(self.db, scan_id, self.clock, PROGRESS_INTERVAL_S)
        budget = self.settings.endpoint_hard_budget_s
        try:
            self.db.set_running(scan_id)
            holder: dict[str, object] = {}

            def work() -> None:
                try:
                    holder["result"] = self.scanner.scan_endpoint(spec, options, progress)
                except BaseException as exc:
                    holder["error"] = exc

            worker = threading.Thread(
                target=work, name=f"pqcheckup-scan-{log_ref(scan_id)}", daemon=True
            )
            worker.start()
            worker.join(budget)
            if worker.is_alive():
                progress.close()
                log.warning(
                    "result %s: scan exceeded the %.0f s hard budget", log_ref(scan_id), budget
                )
                self.db.fail_scan(scan_id, MSG_TIMEOUT.format(s=int(budget)), iso_at(self.clock()))
                return
            progress.close()
            if "error" in holder:
                raise holder["error"]  # type: ignore[misc]
            ep = holder.get("result")
            if not isinstance(ep, EndpointResult):
                raise TypeError("scanner returned no EndpointResult")
            if _blocked_error(ep):
                self.db.fail_scan(scan_id, MSG_BLOCKED, iso_at(self.clock()))
                return
            report = self.scanner.build_report([ep], None, options, scan_id=scan_id)
            self.db.finish_scan(
                scan_id,
                raw_json=serialization.dumps(ep, indent=None),
                report_json=serialization.dumps(report, indent=None),
                grade=report.summary.overall_grade.value,
                finished_at=iso_at(self.clock()),
            )
            self._event("scan_done", scan_id)
        except BlockedAddress:
            self.db.fail_scan(scan_id, MSG_BLOCKED, iso_at(self.clock()))
        except (ResolutionError, InvalidTarget):
            self.db.fail_scan(scan_id, MSG_UNRESOLVED, iso_at(self.clock()))
        except Exception:
            log.exception("endpoint scan of result %s failed", log_ref(scan_id))
            self.db.fail_scan(scan_id, MSG_INTERNAL, iso_at(self.clock()))

    # ------------------------------------------------------------------ connection-graph scans
    def graph_options(self, spec: TargetSpec) -> ScanOptions:
        policy = IpPolicy.ANY if self.settings.allow_private_targets else IpPolicy.PUBLIC_ONLY
        return ScanOptions(
            tls_port=spec.port,
            ip_policy=policy,
            user_agent=self.settings.user_agent,
            include_snippets=False,
        )

    def submit_graph(self, spec: TargetSpec, *, requester_hash: str) -> str:
        """Queue a connection-graph scan. Raises :class:`Busy` when the queue is full."""
        graph_id = new_scan_id()
        now = iso_at(self.clock())
        options = self.graph_options(spec)
        target = f"{spec.host}:{spec.port}"
        with self._lock, self.db.transaction() as conn:
            if self.db.count_active_graphs(conn) >= self.settings.max_queue:
                raise Busy(MSG_BUSY)
            self.db.create_graph(
                graph_id=graph_id,
                target=target,
                requester_hash=requester_hash,
                created_at=now,
                conn=conn,
            )
        self._event("graph_created", graph_id)
        try:
            self._dispatch(self._run_graph, graph_id, target, options)
        except RuntimeError:  # executor shut down
            self.db.fail_graph(graph_id, MSG_BUSY, iso_at(self.clock()))
            raise Busy(MSG_BUSY) from None
        except BaseException:
            try:
                self.db.fail_graph(graph_id, MSG_INTERNAL, iso_at(self.clock()))
            except Exception:
                log.exception("could not mark graph %s as failed", log_ref(graph_id))
            raise
        return graph_id

    def _run_graph(self, graph_id: str, target: str, options: ScanOptions) -> None:
        budget = self.settings.graph_hard_budget_s
        try:
            self.db.set_graph_running(graph_id)
            self.db.set_graph_progress(graph_id, "Reading the page and the origins it loads…")
            holder: dict[str, object] = {}

            def work() -> None:
                try:
                    holder["graph"] = self.scanner.connection_graph(
                        target, options, max_origins=self.settings.max_graph_origins
                    )
                except BaseException as exc:
                    holder["error"] = exc

            worker = threading.Thread(
                target=work, name=f"pqcheckup-graph-{log_ref(graph_id)}", daemon=True
            )
            worker.start()
            worker.join(budget)
            if worker.is_alive():
                log.warning("graph %s exceeded the %.0f s hard budget", log_ref(graph_id), budget)
                self.db.fail_graph(
                    graph_id, MSG_TIMEOUT.format(s=int(budget)), iso_at(self.clock())
                )
                return
            if "error" in holder:
                raise holder["error"]  # type: ignore[misc]
            graph = holder.get("graph")
            if graph is None:
                raise TypeError("scanner returned no ConnectionGraph")
            self.db.finish_graph(
                graph_id,
                result_json=json.dumps(dataclasses.asdict(graph)),
                grade=graph.weakest_grade,
                finished_at=iso_at(self.clock()),
            )
            self._event("graph_done", graph_id)
        except BlockedAddress:
            self.db.fail_graph(graph_id, MSG_BLOCKED, iso_at(self.clock()))
        except (ResolutionError, InvalidTarget):
            self.db.fail_graph(graph_id, MSG_UNRESOLVED, iso_at(self.clock()))
        except Exception:
            log.exception("connection-graph scan %s failed", log_ref(graph_id))
            self.db.fail_graph(graph_id, MSG_INTERNAL, iso_at(self.clock()))

    # ------------------------------------------------------------------ code scans
    def new_upload_dir(self) -> Path:
        """``mkdtemp(prefix="pqcheckup-up-", dir=TMP)``: mode 0700, registered as active."""
        Path(self.settings.tmp_dir).mkdir(parents=True, exist_ok=True)
        path = Path(tempfile.mkdtemp(prefix=UPLOAD_PREFIX, dir=self.settings.tmp_dir))
        os.chmod(path, 0o700)
        with self._lock:
            self._active_uploads.add(str(path))
        return path

    def discard_upload_dir(self, path: Path) -> None:
        shutil.rmtree(path, ignore_errors=True)
        with self._lock:
            self._active_uploads.discard(str(path))

    def _fail_quietly(self, scan_id: str, message: str) -> None:
        try:
            self.db.fail_scan(scan_id, message, iso_at(self.clock()))
        except Exception:
            log.exception("could not mark result %s as failed", log_ref(scan_id))

    def submit_code(
        self, upload_dir: Path, zip_path: Path, *, label: str, requester_hash: str
    ) -> str:
        """Queue a code scan of ``zip_path``. ``upload_dir`` is always removed afterwards.

        Once called, this method owns ``upload_dir``: on any failure it is removed (and dropped
        from the active set) and a created row is marked failed, so nothing leaks or stays queued.
        """
        options = self.code_options()
        scan_id = new_scan_id()
        now = iso_at(self.clock())
        created = False
        try:
            with self._lock, self.db.transaction() as conn:
                if self.db.count_active(conn) >= self.settings.max_queue:
                    raise Busy(MSG_BUSY)
                self.db.create_scan(
                    scan_id=scan_id,
                    kind="code",
                    target=label,
                    ssh=False,
                    options_json=serialization.dumps(options, indent=None),
                    requester_hash=requester_hash,
                    created_at=now,
                    conn=conn,
                )
            created = True
            self._event("code_scan_created", scan_id)
            self._dispatch(self._run_code, scan_id, upload_dir, zip_path, label, options)
        except Busy:
            self.discard_upload_dir(upload_dir)
            raise
        except RuntimeError:  # executor shut down
            self.discard_upload_dir(upload_dir)
            if created:
                self._fail_quietly(scan_id, MSG_BUSY)
            raise Busy(MSG_BUSY) from None
        except BaseException:
            self.discard_upload_dir(upload_dir)
            if created:
                self._fail_quietly(scan_id, MSG_INTERNAL)
            raise
        return scan_id

    def _code_report(
        self, scan_id: str, zip_path: Path, label: str, options: ScanOptions, progress: ProgressFn
    ) -> Report | ChildOutcome:
        """The report, or the child's failure. SYNC mode (tests) runs in-process."""
        if self.settings.sync_jobs:
            return run_code_scan(self.scanner, zip_path, label, options, scan_id, progress)
        outcome = run_isolated(
            self.scanner,
            zip_path,
            label,
            options,
            scan_id,
            time_limit_s=self.settings.code_hard_limit_s,
            memory_bytes=self.settings.code_memory_mb * 2**20,
            progress=progress,
            cancel=self._stop,
        )
        if outcome.kind != "ok":
            return outcome
        report = serialization.load_report(outcome.report_json)
        strip_source_text(report)
        return report

    def _code_failure(self, scan_id: str, outcome: ChildOutcome) -> str:
        ref = log_ref(scan_id)
        if outcome.kind == "rejected":
            return f"Archive rejected: {outcome.detail}"
        if outcome.kind == "timeout":
            log.warning(
                "code scan of result %s killed at the %.0f s limit",
                ref,
                self.settings.code_hard_limit_s,
            )
            return MSG_CODE_TIMEOUT
        if outcome.kind == "memory":
            log.warning("code scan of result %s ran out of memory", ref)
            return MSG_CODE_MEMORY
        if outcome.kind == "too_large":
            log.warning("code scan of result %s exceeded the size cap", ref)
            return MSG_CODE_TOO_LARGE
        if outcome.kind == "interrupted":
            return MSG_INTERRUPTED
        log.error("code scan of result %s failed in its worker process: %s", ref, outcome.detail)
        return MSG_INTERNAL

    def _run_code(
        self, scan_id: str, upload_dir: Path, zip_path: Path, label: str, options: ScanOptions
    ) -> None:
        progress = _ThrottledProgress(self.db, scan_id, self.clock, PROGRESS_INTERVAL_S)
        try:
            self.db.set_running(scan_id)
            try:
                report = self._code_report(scan_id, zip_path, label, options, progress)
            finally:
                # Delete the upload before any result is written, so a scan that reads as
                # finished never still has the user's code on disk.
                progress.close()
                self.discard_upload_dir(upload_dir)
            if isinstance(report, ChildOutcome):
                self.db.fail_scan(
                    scan_id, self._code_failure(scan_id, report), iso_at(self.clock())
                )
                return
            self.db.finish_scan(
                scan_id,
                raw_json=None,
                report_json=serialization.dumps(report, indent=None),
                grade=report.summary.overall_grade.value,
                finished_at=iso_at(self.clock()),
            )
            self._event("scan_done", scan_id)
        except ArchiveRejected as exc:
            self._fail_quietly(scan_id, f"Archive rejected: {exc.reason}")
        except MemoryError:
            self._fail_quietly(scan_id, MSG_CODE_MEMORY)
        except Exception:
            log.exception("code scan of result %s failed", log_ref(scan_id))
            self._fail_quietly(scan_id, MSG_INTERNAL)
        finally:
            progress.close()
            self.discard_upload_dir(upload_dir)

    # ------------------------------------------------------------------ cleanup
    def sweep_uploads(self, max_age_s: float = UPLOAD_MAX_AGE_S) -> int:
        """Remove ``pqcheckup-up-*`` directories older than ``max_age_s`` that no job is using."""
        root = Path(self.settings.tmp_dir)
        if not root.is_dir():
            return 0
        removed = 0
        cutoff = time.time() - max_age_s
        with self._lock:
            active = set(self._active_uploads)
        with os.scandir(root) as entries:
            for entry in entries:
                if not entry.name.startswith(UPLOAD_PREFIX) or entry.path in active:
                    continue
                try:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.stat(follow_symlinks=False).st_mtime > cutoff:
                        continue
                except OSError:
                    continue
                shutil.rmtree(entry.path, ignore_errors=True)
                removed += 1
        return removed

    def cleanup_once(self) -> dict[str, int]:
        """One retention pass (§8.3); also used by ``pqcheckup-admin purge``.

        Besides deleting expired rows it blanks every IP hash older than 24 hours (rate-limit
        events are deleted; result rows keep everything else) and unlinks usage events older
        than 24 hours from their result (``ref`` -> NULL; the counts stay).
        """
        now = self.clock()
        s = self.settings
        counts = {
            "code_scans": self.db.delete_scans_before(
                "code", iso_at(now - s.code_retention_hours * 3600)
            ),
            "endpoint_scans": self.db.delete_scans_before(
                "endpoint", iso_at(now - s.result_retention_days * 86400)
            ),
            "graph_scans": self.db.delete_graphs_before(
                iso_at(now - s.result_retention_days * 86400)
            ),
            "requester_hashes": self.db.clear_requester_hashes_before(
                iso_at(now - IP_HASH_RETENTION_S)
            ),
            "event_refs": self.db.clear_event_refs_before(iso_at(now - EVENT_REF_RETENTION_S)),
            "rate_events": self.db.delete_rate_events_before(now - IP_HASH_RETENTION_S),
            "uploads": self.sweep_uploads(),
            "optout_tokens": self.db.delete_optout_tokens_before(iso_at(now - OPTOUT_TOKEN_TTL_S)),
            "blocklist_expired": self.db.delete_expired_blocklist(iso_at(now)),
        }
        if any(counts.values()):
            self.db.checkpoint()  # do not leave the old values in the WAL file
        return counts

    def _cleanup_loop(self) -> None:
        while not self._stop.wait(self.settings.cleanup_interval_s):
            try:
                counts = self.cleanup_once()
                if any(counts.values()):
                    log.info("cleanup: %s", counts)
            except Exception:
                log.exception("cleanup pass failed")
            try:
                mon = self.monitor_once()
                if any(mon.values()):
                    log.info("monitor: %s", mon)
            except Exception:
                log.exception("monitor pass failed")

    # ------------------------------------------------------------------ monitoring
    def _scan_now(self, spec: TargetSpec, options: ScanOptions) -> EndpointResult | None:
        """Run one endpoint scan to completion, honouring the hard budget. ``None`` on timeout.

        Used by monitoring re-checks: the result is not persisted as a scan row (we keep only the
        watch's last grade, never retained scan-subject data).
        """
        holder: dict[str, object] = {}

        def work() -> None:
            try:
                holder["result"] = self.scanner.scan_endpoint(spec, options, None)
            except BaseException as exc:
                holder["error"] = exc

        worker = threading.Thread(target=work, name="pqcheckup-monitor-scan", daemon=True)
        worker.start()
        # A shorter budget than user scans: monitor runs inline in the cleanup thread, so a slow
        # (attacker-chosen) host must not stall retention/cleanup for the full endpoint budget.
        worker.join(self.settings.monitor_scan_budget_s)
        if worker.is_alive():
            return None
        if "error" in holder:
            raise holder["error"]  # type: ignore[misc]
        result = holder.get("result")
        return result if isinstance(result, EndpointResult) else None

    def _nearest_deadline(self, report: Report) -> str | None:
        limit = self.settings.deadline_alert_days
        upcoming = [
            d
            for d in report.deadlines
            if 0 < d.days_remaining <= limit and d.verification == "primary"
        ]
        if not upcoming:
            return None
        soonest = min(upcoming, key=lambda d: d.days_remaining)
        return f"{soonest.title} in {soonest.days_remaining} day" + (
            "" if soonest.days_remaining == 1 else "s"
        )

    def _recheck_watch(self, watch: WatchRow) -> tuple[str, str | None] | None:
        """Re-scan a watched endpoint. Returns ``(grade, nearest_deadline)`` or ``None`` on a scan
        failure (blocked, unresolved, timed out), so the caller leaves the watch untouched."""
        spec = TargetSpec(*_split_target(watch.target))
        options = self.options_of_json(watch.options_json)
        try:
            ep = self._scan_now(spec, options)
        except (BlockedAddress, ResolutionError, InvalidTarget):
            return None
        except Exception:
            log.exception("monitor re-scan of a watch failed")
            return None
        if ep is None or _blocked_error(ep):
            return None
        report = self.scanner.build_report([ep], None, options, scan_id=new_scan_id())
        return report.summary.overall_grade.value, self._nearest_deadline(report)

    def options_of_json(self, options_json: str) -> ScanOptions:
        try:
            data = json.loads(options_json)
            if isinstance(data, dict):
                return serialization.from_dict(ScanOptions, data)
        except (TypeError, ValueError):
            log.warning("a watch has unreadable options")
        return ScanOptions()

    def monitor_once(self) -> dict[str, int]:
        """Re-check watches that are due, alerting their webhook when the grade changes.

        The first check of a watch only records a baseline grade (no alert); later checks alert on
        any change. A webhook that keeps failing is counted down and eventually deactivated.
        """
        if not self.settings.monitor_enabled:
            return {}
        now = self.clock()
        cutoff = iso_at(now - self.settings.monitor_interval_s)
        due = self.db.due_watches(cutoff, self.settings.monitor_batch)
        checked = alerts = 0
        base = self.settings.public_url
        for watch in due:
            outcome = self._recheck_watch(watch)
            if outcome is None:
                continue  # transient failure: try again next pass, do not touch last_checked
            grade, deadline = outcome
            checked += 1
            host = _split_target(watch.target)[0]
            if watch.last_grade is not None and grade != watch.last_grade:
                payload = notify.grade_change_payload(
                    host,
                    watch.last_grade,
                    grade,
                    result_url=base,
                    stop_url=f"{base}/watch/{watch.id}/stop",
                    deadline=deadline,
                )
                try:
                    notify.post_webhook(
                        watch.webhook_url,
                        payload,
                        timeout_s=self.settings.webhook_timeout_s,
                        allow_private=self.settings.allow_private_targets,
                    )
                    alerts += 1
                except notify.WebhookError:
                    self.db.bump_watch_fail(watch.id, self.settings.webhook_max_fails)
                    continue  # leave last_grade/last_checked so the change still alerts next pass
            self.db.record_watch_check(watch.id, grade, iso_at(self.clock()))
        return {"watches_checked": checked, "watch_alerts": alerts}

    # ------------------------------------------------------------------ helpers for routes
    def load_report(self, row: ScanRow) -> Report | None:
        if row.report_json is None:
            return None
        return serialization.load_report(row.report_json)

    def load_graph(self, row: GraphRow) -> dict[str, object] | None:
        """The stored ConnectionGraph as a plain dict (the template reads it directly)."""
        if row.result_json is None:
            return None
        try:
            data = json.loads(row.result_json)
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def options_of(self, row: ScanRow) -> ScanOptions:
        try:
            data = json.loads(row.options_json)
            if isinstance(data, dict):
                return serialization.from_dict(ScanOptions, data)
        except (TypeError, ValueError):
            log.warning("result %s has unreadable options", log_ref(row.id))
        return ScanOptions()
