"""``pqcheckup-admin``: operator commands for the web app database (IMPLEMENTATION_PLAN.md §8.4).

::

    pqcheckup-admin [--db PATH] leads list [--limit N]
    pqcheckup-admin [--db PATH] leads export --csv [--out FILE]
    pqcheckup-admin [--db PATH] blocklist add DOMAIN [--years N] [--method manual]
    pqcheckup-admin [--db PATH] blocklist remove DOMAIN
    pqcheckup-admin [--db PATH] blocklist list
    pqcheckup-admin [--db PATH] stats
    pqcheckup-admin [--db PATH] purge [--domain DOMAIN]

The database path defaults to ``$PQCHECKUP_DB_PATH`` (then ``./build/pqcheckup.db``).
``blocklist add``
mirrors a verified opt-out (manual requests by email): it also deletes the domain's stored
results. ``purge`` runs one retention pass, or deletes one domain's results with ``--domain``.
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, fields
from typing import TextIO

from pqcheckup.web.db import Database, LeadRow, iso_at
from pqcheckup.web.security import strip_controls
from pqcheckup.web.validation import TargetRejected, normalize_domain

__all__ = ["main"]

CSV_FIELDS = [f.name for f in fields(LeadRow)]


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
        company = f" ({_t(lead.company)})" if lead.company else ""
        scan = f" scan={_t(lead.scan_id)}" if lead.scan_id else ""
        print(
            f"#{lead.id} {_t(lead.created_at)} {_t(lead.name)} <{_t(lead.email)}>{company}{scan}",
            file=out,
        )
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


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    out = sys.stdout
    db = _db(args)
    if args.command == "leads":
        if args.action == "list":
            _leads_list(db, args.limit, out)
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
    elif args.command == "stats":
        _stats(db, out)
    elif args.command == "purge":
        _purge(db, _domain(args.domain) if args.domain else None, out)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
