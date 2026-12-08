"""``pqcheckup-admin``: operator commands for the web app database (IMPLEMENTATION_PLAN.md §8.4).

::

    pqcheckup-admin [--db PATH] leads list [--limit N]
    pqcheckup-admin [--db PATH] leads export --csv [--out FILE]
    pqcheckup-admin [--db PATH] leads delete ID [--yes]
    pqcheckup-admin [--db PATH] results delete SCAN_ID [--yes]
    pqcheckup-admin [--db PATH] blocklist add DOMAIN [--years N] [--method manual]
    pqcheckup-admin [--db PATH] blocklist remove DOMAIN
    pqcheckup-admin [--db PATH] blocklist list
    pqcheckup-admin [--db PATH] stats
    pqcheckup-admin [--db PATH] purge [--domain DOMAIN]

The database path defaults to ``$PQCHECKUP_DB_PATH`` (then ``./build/pqcheckup.db``).
``blocklist add``
mirrors a verified opt-out (manual requests by email): it also deletes the domain's stored
results. ``purge`` runs one retention pass, or deletes one domain's results with ``--domain``.

``leads delete`` and ``results delete`` honour deletion requests ("Ask us to delete a result or
your audit request at any time"). Both print what they are about to delete and ask for
confirmation; ``--yes`` skips the question (needed when stdin is not a terminal, otherwise
nothing is deleted and the exit status is 1). ``results delete`` removes the result and every
copy of its handshakes (re-filtered versions and 1-hour cache reuses share them, and the cache
would serve them again), and unlinks their usage events (the counts stay).
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, fields
from typing import TextIO

from pqcheckup.web.db import Database, LeadRow, ScanRow, iso_at
from pqcheckup.web.security import strip_controls
from pqcheckup.web.validation import TargetRejected, normalize_domain

__all__ = ["main"]

CSV_FIELDS = [f.name for f in fields(LeadRow)]
SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")  # as pqcheckup.web.context.SCAN_ID_RE


def _db(args: argparse.Namespace) -> Database:
    db = Database(args.db)
    db.migrate()
    return db


def _domain(text: str) -> str:
    try:
        return normalize_domain(text)
    except TargetRejected as exc:
        raise SystemExit(f"pqcheckup-admin: {text!r}: {exc.message}") from exc


def _t(value: object) -> str:
    """Visitor text for the terminal: one line, control characters shown as "?"."""
    return strip_controls(str(value), replacement="?")


def _safe_csv_cell(value: object) -> object:
    """Strip control characters and neutralise spreadsheet formula injection."""
    if not isinstance(value, str):
        return value
    value = strip_controls(value, keep_newlines=True, replacement="")
    if value[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def _leads_list(db: Database, limit: int, out: TextIO) -> None:
    leads = db.list_leads(limit)
    if not leads:
        print("no leads", file=out)
        return
    for lead in leads:
        print(_lead_line(lead), file=out)
        extras = [
            f"country={_t(lead.country)}" if lead.country else "",
            f"budget={_t(lead.budget)}" if lead.budget else "",
            f"frameworks={_t(lead.frameworks)}" if lead.frameworks else "",
            f"domains={_t(lead.domains)}" if lead.domains else "",
        ]
        if any(extras):
            print("    " + " ".join(e for e in extras if e), file=out)
        if lead.message:
            print("    " + _t(lead.message.replace("\n", " ")[:300]), file=out)


def _leads_export(db: Database, out: TextIO) -> None:
    writer = csv.DictWriter(out, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for lead in reversed(db.list_leads()):
        writer.writerow({k: _safe_csv_cell(v) for k, v in asdict(lead).items()})


def _confirm(question: str, yes: bool, out: TextIO, inp: TextIO) -> bool:
    """``--yes``, or an interactive "y"; never deletes silently when stdin is not a terminal."""
    if yes:
        return True
    if not inp.isatty():
        print("not deleted: add --yes to confirm (stdin is not a terminal)", file=out)
        return False
    print(f"{question} [y/N] ", end="", file=out, flush=True)
    answer = inp.readline().strip().lower()
    if answer in ("y", "yes"):
        return True
    print("not deleted", file=out)
    return False


def _lead_line(lead: LeadRow) -> str:
    company = f" ({_t(lead.company)})" if lead.company else ""
    scan = f" scan={_t(lead.scan_id)}" if lead.scan_id else ""
    return f"#{lead.id} {_t(lead.created_at)} {_t(lead.name)} <{_t(lead.email)}>{company}{scan}"


def _leads_delete(db: Database, lead_id: int, yes: bool, out: TextIO, inp: TextIO) -> int:
    lead = db.get_lead(lead_id)
    if lead is None:
        print(f"no lead #{lead_id}", file=out)
        return 1
    print(f"lead {_lead_line(lead)}", file=out)
    if not _confirm(f"Delete lead #{lead.id}?", yes, out, inp):
        return 1
    deleted, unlinked = db.delete_lead(lead)
    db.checkpoint()  # secure_delete zeroed the row; drop old copies from the WAL too
    print(
        f"deleted lead #{lead.id} ({_t(lead.name)} <{_t(lead.email)}>); "
        f"unlinked {unlinked} usage event(s)",
        file=out,
    )
    return 0 if deleted else 1


def _result_line(row: ScanRow) -> str:
    what = "website" if row.kind == "endpoint" else "code"
    grade = f" grade {_t(row.grade)}" if row.grade else ""
    return f"{row.id} {what} {_t(row.target)} {row.state}{grade} created {_t(row.created_at)}"


def _results_delete(db: Database, scan_id: str, yes: bool, out: TextIO, inp: TextIO) -> int:
    scan_id = scan_id.strip().rstrip("/").rsplit("/", 1)[-1]  # accept a pasted result link
    row = db.get_scan(scan_id) if SCAN_ID_RE.match(scan_id) else None
    if row is None:
        print(f"no result {_t(scan_id)}", file=out)
        return 1
    ids = db.scan_copies(row)
    print(f"result {_result_line(row)}", file=out)
    copies = [i for i in ids if i != row.id]
    if copies:
        print(f"and {len(copies)} copy(ies) of the same handshakes:", file=out)
        for other in copies:
            copy_row = db.get_scan(other)
            if copy_row is not None:
                print(f"  {_result_line(copy_row)}", file=out)
    if not _confirm(f"Delete {len(ids)} result(s)?", yes, out, inp):
        return 1
    deleted, unlinked = db.delete_scans(ids)
    db.checkpoint()
    print(
        f"deleted {deleted} result(s): {', '.join(ids)}; unlinked {unlinked} usage event(s)",
        file=out,
    )
    return 0


def _stats(db: Database, out: TextIO) -> None:
    now = time.time()
    print("scans by kind:state", file=out)
    for key, n in sorted(db.scan_counts().items()):
        print(f"  {key:<20} {n}", file=out)
    for label, seconds in (("last 24 h", 86400), ("last 30 days", 30 * 86400)):
        print(f"events, {label}", file=out)
        for key, n in db.event_counts(iso_at(now - seconds)).items():
            print(f"  {key:<20} {n}", file=out)
    print(f"leads total          {len(db.list_leads())}", file=out)
    print(f"blocklisted domains  {len(db.blocklist_list())}", file=out)
    hits = db.country_hits()
    if hits:
        total = sum(h.hits for h in hits)
        print(f"visits by country (aggregate, {total} total)", file=out)
        for h in hits:
            print(f"  {h.country:<4} {h.hits}", file=out)


def _purge(db: Database, domain: str | None, out: TextIO) -> None:
    if domain:
        deleted = db.delete_scans_for_domain(domain)
        print(f"deleted {deleted} stored result(s) for {domain} and its subdomains", file=out)
        return
    from pqcheckup.web.config import Settings
    from pqcheckup.web.jobs import EngineScanner, JobManager

    settings = Settings.from_env({**os.environ, "PQCHECKUP_ENV": "development"})
    counts = JobManager(settings, db, EngineScanner()).cleanup_once()
    for key, n in counts.items():
        print(f"{key:<20} {n}", file=out)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqcheckup-admin", description="Post-Quantum Checkup web admin."
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("PQCHECKUP_DB_PATH", "./build/pqcheckup.db"),
        help="SQLite path (default: $PQCHECKUP_DB_PATH or ./build/pqcheckup.db)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    leads = sub.add_parser("leads", help="audit requests")
    leads_sub = leads.add_subparsers(dest="action", required=True)
    leads_list = leads_sub.add_parser("list", help="newest first")
    leads_list.add_argument("--limit", type=int, default=50)
    leads_export = leads_sub.add_parser("export", help="all leads as CSV")
    leads_export.add_argument("--csv", action="store_true", required=True, help="CSV output")
    leads_export.add_argument("--out", default="-", help="file path or - for stdout")
    leads_delete = leads_sub.add_parser("delete", help="delete one audit request")
    leads_delete.add_argument("id", type=int, help="the #number shown by leads list")
    leads_delete.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    results = sub.add_parser("results", help="stored website and code results")
    results_sub = results.add_subparsers(dest="action", required=True)
    results_delete = results_sub.add_parser(
        "delete", help="delete one result (and copies of its handshakes)"
    )
    results_delete.add_argument("scan_id", help="the result id, or its /r/ or /c/ link")
    results_delete.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    block = sub.add_parser("blocklist", help="domains that must not be scanned")
    block_sub = block.add_subparsers(dest="action", required=True)
    block_add = block_sub.add_parser("add", help="block a domain and its subdomains")
    block_add.add_argument("domain")
    block_add.add_argument("--years", type=float, default=2.0)
    block_add.add_argument("--method", default="manual")
    block_rm = block_sub.add_parser("remove", help="unblock a domain")
    block_rm.add_argument("domain")
    block_sub.add_parser("list", help="show all entries")

    sub.add_parser("stats", help="usage counts")
    purge = sub.add_parser("purge", help="run retention now, or delete one domain's results")
    purge.add_argument("--domain", default=None)
    return parser


def main(argv: Sequence[str] | None = None, *, stdin: TextIO | None = None) -> int:
    args = _parser().parse_args(argv)
    out = sys.stdout
    inp = stdin if stdin is not None else sys.stdin
    db = _db(args)
    if args.command == "leads":
        if args.action == "list":
            _leads_list(db, args.limit, out)
        elif args.action == "delete":
            return _leads_delete(db, args.id, args.yes, out, inp)
        elif args.out == "-":
            _leads_export(db, out)
        else:
            with open(args.out, "w", encoding="utf-8", newline="") as fh:
                _leads_export(db, fh)
            os.chmod(args.out, 0o600)
            print(f"wrote {args.out}", file=out)
    elif args.command == "blocklist":
        if args.action == "add":
            from pqcheckup.web.optout import apply_optout

            domain = _domain(args.domain)
            deleted = apply_optout(db, domain, time.time(), method=args.method)
            if args.years != 2.0:
                now = time.time()
                db.blocklist_add(
                    domain,
                    added_at=iso_at(now),
                    expires_at=iso_at(now + args.years * 365 * 86400),
                    method=args.method,
                )
            print(f"blocked {domain} and its subdomains; deleted {deleted} result(s)", file=out)
        elif args.action == "remove":
            domain = _domain(args.domain)
            removed = db.blocklist_remove(domain)
            print(f"{'removed' if removed else 'not on the blocklist:'} {domain}", file=out)
        else:
            entries = db.blocklist_list()
            if not entries:
                print("blocklist is empty", file=out)
            for entry in entries:
                print(
                    f"{_t(entry['domain']):<40} until {_t(entry['expires_at'])}"
                    f"  ({_t(entry['method'])})",
                    file=out,
                )
    elif args.command == "results":
        return _results_delete(db, args.scan_id, args.yes, out, inp)
    elif args.command == "stats":
        _stats(db, out)
    elif args.command == "purge":
        _purge(db, _domain(args.domain) if args.domain else None, out)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
