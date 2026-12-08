"""SQLite storage for the web app (IMPLEMENTATION_PLAN.md §8.4).

* WAL journal, ``busy_timeout=5000`` and one short-lived connection per operation, so worker
  threads and request handlers never share a connection.
* ``secure_delete`` is on, so deleted rows and overwritten values are zeroed in the file, and
  :meth:`Database.checkpoint` truncates the WAL after a retention pass, so old page images do
  not linger there either.
* Migrations are ``CREATE TABLE IF NOT EXISTS`` statements tracked in ``schema_version``.
* Text timestamps are ISO-8601 UTC strings ending in ``Z`` (they sort lexicographically);
  ``rate_events.ts`` is a Unix time in seconds.
* Raw client IPs and lead data are never logged from here. ``requester_hash`` holds a keyed HMAC
  of the requester's IP; the retention pass blanks it (``''``) once a row is 24 hours old.
* ``events`` are anonymous counters: ``ref`` (a result id) is set to NULL after 24 hours.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pqcheckup.models import utc_timestamp

__all__ = ["CountryHit", "Database", "GraphRow", "LeadRow", "ScanRow", "iso_at", "parse_iso"]

SCHEMA_VERSION = 4

_MIGRATIONS: dict[int, tuple[str, ...]] = {
    1: (
        """CREATE TABLE IF NOT EXISTS scans(
            id TEXT PRIMARY KEY,
            kind TEXT CHECK(kind IN ('endpoint','code')),
            target TEXT,
            ssh INTEGER DEFAULT 0,
            options_json TEXT NOT NULL,
            state TEXT CHECK(state IN ('queued','running','done','error')),
            progress TEXT,
            error TEXT,
            created_at TEXT NOT NULL,
            finished_at TEXT,
            requester_hash TEXT NOT NULL,
            raw_json TEXT,
            report_json TEXT,
            grade TEXT)""",
        "CREATE INDEX IF NOT EXISTS scans_cache ON scans(kind, target, ssh, state, finished_at)",
        """CREATE TABLE IF NOT EXISTS leads(
            id INTEGER PRIMARY KEY,
            created_at TEXT,
            name TEXT,
            email TEXT,
            company TEXT,
            country TEXT,
            role TEXT,
            domains TEXT,
            frameworks TEXT,
            budget TEXT,
            message TEXT,
            scan_id TEXT,
            consent INTEGER NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS blocklist(
            domain TEXT PRIMARY KEY,
            added_at TEXT,
            expires_at TEXT,
            method TEXT)""",
        """CREATE TABLE IF NOT EXISTS optout_tokens(
            domain TEXT,
            token TEXT,
            created_at TEXT,
            PRIMARY KEY(domain, token))""",
        "CREATE TABLE IF NOT EXISTS rate_events(bucket TEXT, key TEXT, ts REAL)",
        "CREATE INDEX IF NOT EXISTS rate_idx ON rate_events(bucket, key, ts)",
        "CREATE TABLE IF NOT EXISTS events(type TEXT, ref TEXT, ts TEXT)",
    ),
    2: (
        """CREATE TABLE IF NOT EXISTS watches(
            id TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            ssh INTEGER NOT NULL DEFAULT 0,
            options_json TEXT NOT NULL,
            webhook_url TEXT NOT NULL,
            last_grade TEXT,
            last_checked_at TEXT,
            created_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            fail_count INTEGER NOT NULL DEFAULT 0)""",
        "CREATE INDEX IF NOT EXISTS watches_due ON watches(active, last_checked_at)",
    ),
    3: (
        # Connection-graph scans: a site plus the external origins its page loads. Kept in their
        # own table (not scans) so the core scans schema is untouched. result_json holds the
        # serialized ConnectionGraph; grade holds the weakest link.
        """CREATE TABLE IF NOT EXISTS graphs(
            id TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            state TEXT CHECK(state IN ('queued','running','done','error')),
            progress TEXT,
            error TEXT,
            grade TEXT,
            result_json TEXT,
            requester_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            finished_at TEXT)""",
        "CREATE INDEX IF NOT EXISTS graphs_active ON graphs(state, created_at)",
    ),
    4: (
        # Aggregate visitor-country tally. One row per ISO 3166-1 alpha-2 code with a running
        # count. No IP or per-visitor record is stored: the app derives the country from the
        # request IP in memory (see geo.py) and keeps only the total.
        """CREATE TABLE IF NOT EXISTS country_hits(
            country TEXT PRIMARY KEY,
            hits INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL)""",
    ),
}

LEAD_FIELDS = (
    "name",
    "email",
    "company",
    "country",
    "role",
    "domains",
    "frameworks",
    "budget",
    "message",
    "scan_id",
)


def iso_at(ts: float) -> str:
    """Unix time -> ``YYYY-MM-DDTHH:MM:SSZ``."""
    return utc_timestamp(datetime.fromtimestamp(ts, UTC))


def parse_iso(text: str) -> float:
    """``YYYY-MM-DDTHH:MM:SSZ`` -> Unix time."""
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()


@dataclass(frozen=True)
class ScanRow:
    id: str
    kind: str
    target: str
    ssh: bool
    options_json: str
    state: str
    progress: str | None
    error: str | None
    created_at: str
    finished_at: str | None
    requester_hash: str
    raw_json: str | None
    report_json: str | None
    grade: str | None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> ScanRow:
        data = dict(row)
        data["ssh"] = bool(data["ssh"])
        return cls(**data)


@dataclass(frozen=True)
class LeadRow:
    id: int
    created_at: str
    name: str
    email: str
    company: str
    country: str
    role: str
    domains: str
    frameworks: str
    budget: str
    message: str
    scan_id: str
    consent: bool


@dataclass(frozen=True)
class GraphRow:
    id: str
    target: str
    state: str
    progress: str | None
    error: str | None
    grade: str | None
    result_json: str | None
    requester_hash: str
    created_at: str
    finished_at: str | None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> GraphRow:
        return cls(**dict(row))


@dataclass(frozen=True)
class WatchRow:
    id: str
    target: str
    ssh: bool
    options_json: str
    webhook_url: str
    last_grade: str | None
    last_checked_at: str | None
    created_at: str
    active: bool
    fail_count: int


@dataclass(frozen=True)
class CountryHit:
    country: str
    hits: int
    first_seen: str
    last_seen: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> CountryHit:
        return cls(**dict(row))


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class Database:
    """Thin data-access layer over one SQLite file."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)

    # ------------------------------------------------------------------ plumbing
    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """A fresh autocommit connection, closed on exit."""
        conn = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA secure_delete=ON")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """``BEGIN IMMEDIATE`` ... ``COMMIT`` (rolled back on error)."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def migrate(self) -> int:
        """Create the file (and parent dir) and apply pending migrations. Returns the version."""
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
        with self.transaction() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_version("
                "version INTEGER NOT NULL, applied_at TEXT)"
            )
            row = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()
            current = int(row[0] or 0)
            for version in sorted(v for v in _MIGRATIONS if v > current):
                for statement in _MIGRATIONS[version]:
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_version(version, applied_at) VALUES (?, ?)",
                    (version, utc_timestamp()),
                )
                current = version
        return current

    def checkpoint(self) -> bool:
        """Copy the WAL into the main file and truncate it (old page images go with it).

        Returns False when another connection kept it from finishing; the next pass retries.
        """
        try:
            with self.connect() as conn:
                row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        except sqlite3.Error:
            return False
        return row is not None and int(row[0]) == 0

    def ping(self) -> bool:
        try:
            with self.connect() as conn:
                return conn.execute("SELECT 1").fetchone()[0] == 1
        except sqlite3.Error:
            return False

    # ------------------------------------------------------------------ scans
    def create_scan(
        self,
        *,
        scan_id: str,
        kind: str,
        target: str,
        ssh: bool,
        options_json: str,
        requester_hash: str,
        created_at: str,
        state: str = "queued",
        conn: sqlite3.Connection | None = None,
    ) -> None:
        sql = (
            "INSERT INTO scans(id, kind, target, ssh, options_json, state, created_at,"
            " requester_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        )
        args = (scan_id, kind, target, int(ssh), options_json, state, created_at, requester_hash)
        if conn is not None:
            conn.execute(sql, args)
            return
        with self.connect() as c:
            c.execute(sql, args)

    def get_scan(self, scan_id: str) -> ScanRow | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return ScanRow.from_row(row) if row else None

    def set_running(self, scan_id: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE scans SET state = 'running' WHERE id = ? AND state = 'queued'", (scan_id,)
            )

    def set_progress(self, scan_id: str, progress: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE scans SET progress = ? WHERE id = ? AND state IN ('queued','running')",
                (progress, scan_id),
            )

    def finish_scan(
        self,
        scan_id: str,
        *,
        raw_json: str | None,
        report_json: str,
        grade: str,
        finished_at: str,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE scans SET state = 'done', progress = NULL, error = NULL, raw_json = ?,"
                " report_json = ?, grade = ?, finished_at = ? WHERE id = ?",
                (raw_json, report_json, grade, finished_at, scan_id),
            )

    def fail_scan(self, scan_id: str, error: str, finished_at: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE scans SET state = 'error', progress = NULL, error = ?, finished_at = ?"
                " WHERE id = ?",
                (error, finished_at, scan_id),
            )

    def find_cached(self, target: str, ssh: bool, since: str) -> ScanRow | None:
        """Newest ``done`` endpoint scan of ``(target, ssh)`` finished at or after ``since``."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE kind = 'endpoint' AND target = ? AND ssh = ?"
                " AND state = 'done' AND finished_at >= ? AND raw_json IS NOT NULL"
                " ORDER BY finished_at DESC LIMIT 1",
                (target, int(ssh), since),
            ).fetchone()
        return ScanRow.from_row(row) if row else None

    def find_inflight(self, target: str, ssh: bool) -> ScanRow | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE kind = 'endpoint' AND target = ? AND ssh = ?"
                " AND state IN ('queued','running') ORDER BY created_at DESC LIMIT 1",
                (target, int(ssh)),
            ).fetchone()
        return ScanRow.from_row(row) if row else None

    def count_active(self, conn: sqlite3.Connection | None = None) -> int:
        sql = "SELECT COUNT(*) FROM scans WHERE state IN ('queued','running')"
        if conn is not None:
            return int(conn.execute(sql).fetchone()[0])
        with self.connect() as c:
            return int(c.execute(sql).fetchone()[0])

    def recover_interrupted(self, finished_at: str) -> int:
        """Startup: rows left ``queued``/``running`` by a previous process become errors."""
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE scans SET state = 'error', progress = NULL,"
                " error = 'interrupted, please rescan', finished_at = ?"
                " WHERE state IN ('queued','running')",
                (finished_at,),
            )
            return cur.rowcount

    def delete_scans_before(self, kind: str, cutoff: str) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                "DELETE FROM scans WHERE kind = ? AND created_at < ? AND state IN ('done','error')",
                (kind, cutoff),
            )
            return cur.rowcount

    # ------------------------------------------------------------------ connection graphs
    def create_graph(
        self,
        *,
        graph_id: str,
        target: str,
        requester_hash: str,
        created_at: str,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        sql = (
            "INSERT INTO graphs(id, target, state, requester_hash, created_at)"
            " VALUES (?, ?, 'queued', ?, ?)"
        )
        args = (graph_id, target, requester_hash, created_at)
        if conn is not None:
            conn.execute(sql, args)
            return
        with self.connect() as c:
            c.execute(sql, args)

    def get_graph(self, graph_id: str) -> GraphRow | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM graphs WHERE id = ?", (graph_id,)).fetchone()
        return GraphRow.from_row(row) if row else None

    def set_graph_running(self, graph_id: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE graphs SET state = 'running' WHERE id = ? AND state = 'queued'", (graph_id,)
            )

    def set_graph_progress(self, graph_id: str, progress: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE graphs SET progress = ? WHERE id = ? AND state IN ('queued','running')",
                (progress, graph_id),
            )

    def finish_graph(
        self, graph_id: str, *, result_json: str, grade: str, finished_at: str
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE graphs SET state = 'done', progress = NULL, error = NULL,"
                " result_json = ?, grade = ?, finished_at = ? WHERE id = ?",
                (result_json, grade, finished_at, graph_id),
            )

    def fail_graph(self, graph_id: str, error: str, finished_at: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE graphs SET state = 'error', progress = NULL, error = ?, finished_at = ?"
                " WHERE id = ?",
                (error, finished_at, graph_id),
            )

    def count_active_graphs(self, conn: sqlite3.Connection | None = None) -> int:
        sql = "SELECT COUNT(*) FROM graphs WHERE state IN ('queued','running')"
        if conn is not None:
            return int(conn.execute(sql).fetchone()[0])
        with self.connect() as c:
            return int(c.execute(sql).fetchone()[0])

    def recover_interrupted_graphs(self, finished_at: str) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE graphs SET state = 'error', progress = NULL,"
                " error = 'interrupted, please rescan', finished_at = ?"
                " WHERE state IN ('queued','running')",
                (finished_at,),
            )
            return cur.rowcount

    def delete_graphs_before(self, cutoff: str) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                "DELETE FROM graphs WHERE created_at < ? AND state IN ('done','error')",
                (cutoff,),
            )
            return cur.rowcount

    def clear_requester_hashes_before(self, cutoff: str) -> int:
        """Blank the IP hash on every scan and graph row created before ``cutoff``."""
        with self.connect() as conn:
            scans = conn.execute(
                "UPDATE scans SET requester_hash = ''"
                " WHERE requester_hash != '' AND created_at < ?",
                (cutoff,),
            ).rowcount
            graphs = conn.execute(
                "UPDATE graphs SET requester_hash = ''"
                " WHERE requester_hash != '' AND created_at < ?",
                (cutoff,),
            ).rowcount
            return scans + graphs

    def scan_copies(self, row: ScanRow) -> list[str]:
        """Ids of the rows holding the same handshakes as ``row`` (re-filters and cache reuses
        copy ``raw_json``), ``row`` itself included. Code rows have no copies."""
        if row.kind != "endpoint" or row.raw_json is None:
            return [row.id]
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id FROM scans WHERE kind = 'endpoint' AND target = ? AND ssh = ?"
                " AND raw_json = ? ORDER BY created_at, id",
                (row.target, int(row.ssh), row.raw_json),
            ).fetchall()
        ids = [str(r[0]) for r in rows]
        return ids if row.id in ids else [row.id, *ids]

    def delete_scans(self, scan_ids: Sequence[str]) -> tuple[int, int]:
        """Delete these rows and unlink their events (``ref`` -> NULL; the counts stay).

        Returns ``(rows deleted, events unlinked)``.
        """
        if not scan_ids:
            return 0, 0
        marks = ", ".join("?" for _ in scan_ids)
        with self.transaction() as conn:
            deleted = conn.execute(
                f"DELETE FROM scans WHERE id IN ({marks})",  # noqa: S608 - placeholders only
                tuple(scan_ids),
            ).rowcount
            unlinked = conn.execute(
                f"UPDATE events SET ref = NULL WHERE ref IN ({marks})",  # noqa: S608 - placeholders only
                tuple(scan_ids),
            ).rowcount
        return deleted, unlinked

    def delete_scans_for_domain(self, domain: str) -> int:
        """Delete endpoint results for ``domain`` and every subdomain (target is ``host:port``)."""
        esc = _like_escape(domain)
        with self.connect() as conn:
            cur = conn.execute(
                "DELETE FROM scans WHERE kind = 'endpoint' AND"
                " (target LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\')",
                (f"{esc}:%", f"%.{esc}:%"),
            )
            return cur.rowcount

    def scan_counts(self) -> dict[str, int]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT kind, state, COUNT(*) AS n FROM scans GROUP BY kind, state"
            ).fetchall()
        return {f"{r['kind']}:{r['state']}": int(r["n"]) for r in rows}

    # ------------------------------------------------------------------ rate limits
    def rate_hit(
        self, bucket: str, key: str, *, limit: int, window_s: float, now: float
    ) -> float | None:
        """Sliding window. Records the event and returns ``None`` when under ``limit``;
        otherwise records nothing and returns the seconds until a slot frees up."""
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT ts FROM rate_events WHERE bucket = ? AND key = ? AND ts > ? ORDER BY ts",
                (bucket, key, now - window_s),
            ).fetchall()
            if len(rows) >= limit:
                oldest = float(rows[len(rows) - limit][0])
                return max(1.0, oldest + window_s - now)
            conn.execute(
                "INSERT INTO rate_events(bucket, key, ts) VALUES (?, ?, ?)", (bucket, key, now)
            )
        return None

    def delete_rate_events_before(self, cutoff_ts: float) -> int:
        with self.connect() as conn:
            return conn.execute("DELETE FROM rate_events WHERE ts < ?", (cutoff_ts,)).rowcount

    # ------------------------------------------------------------------ leads
    def add_lead(self, *, created_at: str, consent: bool, **fields: str) -> int:
        unknown = set(fields) - set(LEAD_FIELDS)
        if unknown:
            raise ValueError(f"unknown lead fields {sorted(unknown)}")
        values = [fields.get(name, "") for name in LEAD_FIELDS]
        with self.connect() as conn:
            cur = conn.execute(
                f"INSERT INTO leads(created_at, {', '.join(LEAD_FIELDS)}, consent)"  # noqa: S608 - fixed column names
                f" VALUES (?, {', '.join('?' for _ in LEAD_FIELDS)}, ?)",
                (created_at, *values, int(consent)),
            )
            return int(cur.lastrowid or 0)

    @staticmethod
    def _lead(row: sqlite3.Row) -> LeadRow:
        data = {k: ("" if row[k] is None else row[k]) for k in row.keys()}  # noqa: SIM118
        data["consent"] = bool(data["consent"])
        return LeadRow(**data)

    def list_leads(self, limit: int | None = None) -> list[LeadRow]:
        sql = "SELECT * FROM leads ORDER BY id DESC"
        args: tuple[Any, ...] = ()
        if limit is not None:
            sql += " LIMIT ?"
            args = (limit,)
        with self.connect() as conn:
            rows = conn.execute(sql, args).fetchall()
        return [self._lead(row) for row in rows]

    def get_lead(self, lead_id: int) -> LeadRow | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM leads WHERE id = ?", (lead_id,)).fetchone()
        return self._lead(row) if row else None

    def delete_lead(self, lead: LeadRow) -> tuple[int, int]:
        """Delete ``lead`` and unlink its ``lead_submitted`` event(s) from its result.

        Returns ``(leads deleted, events unlinked)``; the event counts stay.
        """
        with self.transaction() as conn:
            deleted = conn.execute("DELETE FROM leads WHERE id = ?", (lead.id,)).rowcount
            unlinked = 0
            if lead.scan_id:
                unlinked = conn.execute(
                    "UPDATE events SET ref = NULL WHERE type = 'lead_submitted' AND ref = ?",
                    (lead.scan_id,),
                ).rowcount
        return deleted, unlinked

    # ------------------------------------------------------------------ blocklist
    def blocklist_add(self, domain: str, *, added_at: str, expires_at: str, method: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO blocklist(domain, added_at, expires_at, method) VALUES (?, ?, ?, ?)"
                " ON CONFLICT(domain) DO UPDATE SET added_at = excluded.added_at,"
                " expires_at = excluded.expires_at, method = excluded.method",
                (domain, added_at, expires_at, method),
            )

    def blocklist_remove(self, domain: str) -> bool:
        with self.connect() as conn:
            return conn.execute("DELETE FROM blocklist WHERE domain = ?", (domain,)).rowcount > 0

    def blocklist_list(self) -> list[dict[str, str]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM blocklist ORDER BY domain").fetchall()
        return [dict(r) for r in rows]

    def blocklist_match(self, candidates: Sequence[str], now: str) -> str | None:
        """First unexpired blocklist entry among ``candidates`` (a domain and its parents)."""
        if not candidates:
            return None
        marks = ", ".join("?" for _ in candidates)
        with self.connect() as conn:
            row = conn.execute(
                f"SELECT domain FROM blocklist WHERE domain IN ({marks})"  # noqa: S608 - placeholders only
                " AND (expires_at IS NULL OR expires_at > ?) ORDER BY length(domain) LIMIT 1",
                (*candidates, now),
            ).fetchone()
        return str(row[0]) if row else None

    def delete_expired_blocklist(self, now: str) -> int:
        with self.connect() as conn:
            return conn.execute(
                "DELETE FROM blocklist WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,)
            ).rowcount

    # ------------------------------------------------------------------ opt-out tokens
    def optout_add(self, domain: str, token: str, created_at: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO optout_tokens(domain, token, created_at) VALUES (?, ?, ?)",
                (domain, token, created_at),
            )

    def optout_valid(self, domain: str, token: str, since: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM optout_tokens WHERE domain = ? AND token = ? AND created_at >= ?",
                (domain, token, since),
            ).fetchone()
        return row is not None

    def optout_delete(self, domain: str) -> int:
        with self.connect() as conn:
            return conn.execute("DELETE FROM optout_tokens WHERE domain = ?", (domain,)).rowcount

    def delete_optout_tokens_before(self, cutoff: str) -> int:
        with self.connect() as conn:
            return conn.execute(
                "DELETE FROM optout_tokens WHERE created_at < ?", (cutoff,)
            ).rowcount

    # ------------------------------------------------------------------ watches
    def create_watch(
        self,
        *,
        watch_id: str,
        target: str,
        ssh: bool,
        options_json: str,
        webhook_url: str,
        created_at: str,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO watches(id, target, ssh, options_json, webhook_url, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (watch_id, target, int(ssh), options_json, webhook_url, created_at),
            )

    def _watch_from_row(self, row: tuple[object, ...]) -> WatchRow:
        return WatchRow(
            id=str(row[0]),
            target=str(row[1]),
            ssh=bool(row[2]),
            options_json=str(row[3]),
            webhook_url=str(row[4]),
            last_grade=row[5] if row[5] is None else str(row[5]),
            last_checked_at=row[6] if row[6] is None else str(row[6]),
            created_at=str(row[7]),
            active=bool(row[8]),
            fail_count=int(row[9]),
        )

    def get_watch(self, watch_id: str) -> WatchRow | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT id, target, ssh, options_json, webhook_url, last_grade, last_checked_at,"
                " created_at, active, fail_count FROM watches WHERE id = ?",
                (watch_id,),
            ).fetchone()
        return self._watch_from_row(row) if row else None

    def count_active_watches(self, target: str | None = None) -> int:
        sql = "SELECT COUNT(*) FROM watches WHERE active = 1"
        params: tuple[object, ...] = ()
        if target is not None:
            sql += " AND target = ?"
            params = (target,)
        with self.connect() as conn:
            return int(conn.execute(sql, params).fetchone()[0])

    def due_watches(self, cutoff: str, limit: int) -> list[WatchRow]:
        """Active watches never checked, or last checked before ``cutoff`` (oldest first)."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, target, ssh, options_json, webhook_url, last_grade, last_checked_at,"
                " created_at, active, fail_count FROM watches WHERE active = 1"
                " AND (last_checked_at IS NULL OR last_checked_at < ?)"
                " ORDER BY last_checked_at IS NOT NULL, last_checked_at LIMIT ?",
                (cutoff, limit),
            ).fetchall()
        return [self._watch_from_row(r) for r in rows]

    def record_watch_check(self, watch_id: str, grade: str | None, checked_at: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE watches SET last_grade = ?, last_checked_at = ?, fail_count = 0"
                " WHERE id = ?",
                (grade, checked_at, watch_id),
            )

    def bump_watch_fail(self, watch_id: str, max_fails: int) -> None:
        """Count one webhook failure; deactivate the watch once it reaches ``max_fails``."""
        with self.connect() as conn:
            conn.execute(
                "UPDATE watches SET fail_count = fail_count + 1,"
                " active = CASE WHEN fail_count + 1 >= ? THEN 0 ELSE active END WHERE id = ?",
                (max_fails, watch_id),
            )

    def deactivate_watch(self, watch_id: str) -> bool:
        with self.connect() as conn:
            return (
                conn.execute(
                    "UPDATE watches SET active = 0 WHERE id = ? AND active = 1", (watch_id,)
                ).rowcount
                > 0
            )

    def delete_watches_for_domain(self, domain: str) -> int:
        """Remove watches whose target host is ``domain`` (used by opt-out)."""
        like = f"{_like_escape(domain)}:%"
        with self.connect() as conn:
            return conn.execute(
                "DELETE FROM watches WHERE target LIKE ? ESCAPE '\\'", (like,)
            ).rowcount

    # ------------------------------------------------------------------ events
    def add_event(self, event_type: str, ref: str | None, ts: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO events(type, ref, ts) VALUES (?, ?, ?)", (event_type, ref, ts)
            )

    def clear_event_refs_before(self, cutoff: str) -> int:
        """Unlink events older than ``cutoff`` from their result (``ref`` -> NULL). The rows, and
        so the counts, stay."""
        with self.connect() as conn:
            return conn.execute(
                "UPDATE events SET ref = NULL WHERE ref IS NOT NULL AND ts < ?", (cutoff,)
            ).rowcount

    def event_counts(self, since: str | None = None) -> dict[str, int]:
        sql = "SELECT type, COUNT(*) AS n FROM events"
        args: tuple[str, ...] = ()
        if since is not None:
            sql += " WHERE ts >= ?"
            args = (since,)
        sql += " GROUP BY type ORDER BY type"
        with self.connect() as conn:
            rows = conn.execute(sql, args).fetchall()
        return {str(r["type"]): int(r["n"]) for r in rows}

    # ------------------------------------------------------------------ country tally
    def bump_country(self, country: str, *, at: str) -> None:
        """Increment the aggregate hit count for one ISO country code. No IP is stored."""
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO country_hits(country, hits, first_seen, last_seen)"
                " VALUES (?, 1, ?, ?)"
                " ON CONFLICT(country) DO UPDATE SET"
                " hits = hits + 1, last_seen = excluded.last_seen",
                (country, at, at),
            )

    def country_hits(self) -> list[CountryHit]:
        """Every country's running hit count, most hits first."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT country, hits, first_seen, last_seen FROM country_hits"
                " ORDER BY hits DESC, country"
            ).fetchall()
        return [CountryHit.from_row(r) for r in rows]
