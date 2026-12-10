"""Command-line interface (IMPLEMENTATION_PLAN.md §7.10). Owner: workstream C.

    pqcheckup scan [DOMAIN ...] [--ssh] [--port N] [--ssh-port N] [--code PATH] [--exclude GLOB]...
                 [--format html,json,cbom,sarif,md] [--out DIR|-] [--fail-on LEVEL]
                 [--shelf-life YEARS] [--horizon 2030|2035] [--frameworks sama,pci,...|all]
                 [--public-only] [--no-realistic] [--no-http3] [--timeout S] [--no-snippets]
                 [--quiet]
    pqcheckup code PATH [--exclude GLOB]... [--format ...] [--out DIR|-] [--fail-on ...]
                 [--no-snippets] [--quiet]
    pqcheckup --version

Exit codes: 0 OK; 1 a finding at or above --fail-on; 2 usage or input error; 3 nothing could be
scanned; 4 internal error (traceback only with PQCHECKUP_DEBUG=1).
"""

from __future__ import annotations

import argparse
import os
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

if TYPE_CHECKING:
    from pqcheckup.net.graph import ConnectionGraph

from pqcheckup import constants
from pqcheckup.errors import ArchiveRejected, InvalidTarget, PqcheckupError
from pqcheckup.models import Category, Confidence, Context, IpPolicy, Report, ScanOptions

__all__ = [
    "EXIT_FAIL_ON",
    "EXIT_INTERNAL",
    "EXIT_NOTHING_SCANNED",
    "EXIT_OK",
    "EXIT_USAGE",
    "build_parser",
    "fail_on_hit",
    "main",
    "nothing_scanned",
]

EXIT_OK = 0
EXIT_FAIL_ON = 1
EXIT_USAGE = 2
EXIT_NOTHING_SCANNED = 3
EXIT_INTERNAL = 4

DEFAULT_FORMATS = "html,json"
DEFAULT_OUT = "./pqcheckup-out"
FAIL_ON_LEVELS = ("critical", "high", "medium", "low", "none")
_FAIL_ON_CONTEXTS = frozenset({Context.ENDPOINT, Context.PROD, Context.CONFIG, Context.MANIFEST})
_FAIL_ON_CONFIDENCE = frozenset({Confidence.HIGH, Confidence.MEDIUM})
_ANSI = {"A": "32", "B": "32", "C": "33", "D": "33", "F": "31", "?": "2"}


class UsageError(Exception):
    """Bad flags or arguments (exit code 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise UsageError(message)


# --------------------------------------------------------------------------- parser
def _add_output_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip code files matching GLOB (repeatable)",
    )
    p.add_argument(
        "--format",
        default=DEFAULT_FORMATS,
        metavar="LIST",
        help=f"comma-separated output formats: {','.join(constants.OUTPUT_FORMATS)} "
        f"(default {DEFAULT_FORMATS})",
    )
    p.add_argument(
        "--out",
        default=DEFAULT_OUT,
        metavar="DIR|-",
        help=f"output directory, or - for stdout with one format (default {DEFAULT_OUT})",
    )
    p.add_argument(
        "--fail-on",
        default="none",
        choices=FAIL_ON_LEVELS,
        help="exit 1 if a finding at or above this severity exists (default none)",
    )
    p.add_argument("--no-snippets", action="store_true", help="leave code snippets out")
    p.add_argument("--quiet", action="store_true", help="print nothing but errors")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="pqcheckup",
        description="Post-quantum readiness checks for websites, SSH servers and code.",
    )
    parser.add_argument("--version", action="version", version=f"pqcheckup {constants.VERSION}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND", parser_class=_Parser)

    scan = sub.add_parser("scan", help="scan domains (and optionally code)")
    scan.add_argument("domains", nargs="*", metavar="DOMAIN", help="host, host:port or URL")
    scan.add_argument("--ssh", action="store_true", help="also check the SSH server")
    scan.add_argument("--port", type=int, default=443, help="TLS port (default 443)")
    scan.add_argument("--ssh-port", type=int, default=22, help="SSH port (default 22)")
    scan.add_argument("--code", metavar="PATH", help="also scan a directory or .zip")
    _add_output_flags(scan)
    scan.add_argument(
        "--shelf-life",
        type=float,
        metavar="YEARS",
        help="how many years your data must stay secret (flags urgent findings)",
    )
    scan.add_argument("--horizon", type=int, choices=(2030, 2035), default=2030)
    scan.add_argument(
        "--frameworks",
        default="all",
        metavar="LIST",
        help=f"deadlines to show: {','.join(constants.FRAMEWORKS)} or all (default all)",
    )
    scan.add_argument(
        "--public-only", action="store_true", help="refuse private and local addresses"
    )
    scan.add_argument(
        "--no-realistic", action="store_true", help="skip the large ML-KEM hello test"
    )
    scan.add_argument(
        "--no-http3",
        action="store_true",
        help="skip the HTTP/3 (QUIC over UDP) test, even when the site offers HTTP/3",
    )
    scan.add_argument(
        "--timeout", type=float, default=6.0, metavar="S", help="per-probe timeout in seconds"
    )

    code = sub.add_parser("code", help="scan a directory or .zip for cryptography")
    code.add_argument("path", metavar="PATH")
    _add_output_flags(code)

    graph = sub.add_parser(
        "graph", help="grade a site AND the external origins its home page loads"
    )
    graph.add_argument("domain", metavar="DOMAIN", help="host, host:port or URL")
    graph.add_argument("--port", type=int, default=443, help="TLS port (default 443)")
    graph.add_argument(
        "--max-origins", type=int, default=12, metavar="N", help="most origins to grade (max 12)"
    )
    graph.add_argument(
        "--public-only", action="store_true", help="refuse private and local addresses"
    )
    graph.add_argument(
        "--timeout", type=float, default=6.0, metavar="S", help="per-probe timeout in seconds"
    )
    sub.add_parser("mcp", help="run the MCP server over stdio (needs the mcp package)")
    return parser


def _split(text: str) -> list[str]:
    return [p.strip() for p in text.split(",") if p.strip()]


def _formats(text: str) -> list[str]:
    formats = list(dict.fromkeys(_split(text)))
    if not formats:
        raise UsageError("--format needs at least one format")
    bad = [f for f in formats if f not in constants.OUTPUT_FORMATS]
    if bad:
        raise UsageError(
            f"unknown format {bad[0]!r}; choose from {','.join(constants.OUTPUT_FORMATS)}"
        )
    return formats


def _frameworks(text: str) -> tuple[str, ...]:
    items = _split(text) or ["all"]
    if "all" in items:
        return ("all",)
    bad = [f for f in items if f not in constants.FRAMEWORKS]
    if bad:
        raise UsageError(
            f"unknown framework {bad[0]!r}; choose from {','.join(constants.FRAMEWORKS)} or all"
        )
    return tuple(items)


def _port(value: int, flag: str) -> int:
    if not 1 <= value <= 65535:
        raise UsageError(f"{flag} must be between 1 and 65535")
    return value


def _options(args: argparse.Namespace) -> ScanOptions:
    include_snippets = not args.no_snippets
    exclude = tuple(args.exclude or ())
    if args.command == "code":
        return ScanOptions(include_snippets=include_snippets, code_exclude=exclude)
    if args.timeout <= 0:
        raise UsageError("--timeout must be greater than 0")
    if args.shelf_life is not None and args.shelf_life < 0:
        raise UsageError("--shelf-life must be 0 or more")
    return ScanOptions(
        tls_port=_port(args.port, "--port"),
        ssh=args.ssh,
        ssh_port=_port(args.ssh_port, "--ssh-port"),
        timeout_s=args.timeout,
        ip_policy=IpPolicy.PUBLIC_ONLY if args.public_only else IpPolicy.ANY,
        realistic_probe=not args.no_realistic,
        http3_probe=not args.no_http3,
        shelf_life_years=args.shelf_life,
        horizon_year=args.horizon,
        frameworks=_frameworks(args.frameworks),
        include_snippets=include_snippets,
        code_exclude=exclude,
    )


# --------------------------------------------------------------------------- outcome checks
def nothing_scanned(report: Report) -> bool:
    """True when no endpoint answered (TLS or SSH) and no code was scanned."""
    if report.code is not None:
        return False
    for ep in report.endpoints:
        if ep.tls is not None and ep.tls.reachable:
            return False
        if ep.ssh is not None and ep.ssh.reachable:
            return False
    return True


def fail_on_hit(report: Report, level: str) -> bool:
    """A finding at or above ``level`` with confidence ≥ medium, counted context, not PQ."""
    if level == "none":
        return False
    threshold = constants.SEVERITY_ORDER.index(level)
    return any(
        constants.SEVERITY_ORDER.index(f.severity) >= threshold
        and f.confidence in _FAIL_ON_CONFIDENCE
        and f.context in _FAIL_ON_CONTEXTS
        and f.category != Category.PQ
        for f in report.findings
    )


# --------------------------------------------------------------------------- terminal output
def _use_color(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def _grade(grade: str, color: bool) -> str:
    return f"\033[1;{_ANSI.get(grade, '0')}m{grade}\033[0m" if color else grade


def print_summary(report: Report, files: dict[str, Path], stream: TextIO) -> None:
    from pqcheckup.report import copy

    color = _use_color(stream)
    s = report.summary
    rows: list[tuple[str, str, str]] = []
    h3_lines: dict[int, str] = {}  # row index -> HTTP/3 result line
    for ep in report.endpoints:
        key = f"{ep.host}:{ep.port}"
        gr = s.domain_grades.get(key)
        grade = gr.grade.value if gr else "?"
        h3 = copy.http3_short(ep)
        if h3:
            h3_lines[len(rows)] = h3
        rows.append((key, grade, copy.target_verdict(ep, grade, gr.caps if gr else [])))
    if report.code is not None and s.code_grade is not None:
        reason = s.code_grade.reasons[0] if s.code_grade.reasons else ""
        rows.append((f"code: {report.code.root_label}", s.code_grade.grade.value, reason))
    width = max((len(r[0]) for r in rows), default=0)
    out = [f"Post-Quantum Checkup {constants.VERSION}  scan {report.scan_id}"]
    for i, (name, g, verdict) in enumerate(rows):
        out.append(f"  {name.ljust(width)}  {_grade(g, color)}  {verdict}")
        if i in h3_lines:
            out.append(f"  {' ' * width}     {h3_lines[i]}")
    out.append(f"Overall grade: {_grade(s.overall_grade.value, color)}")
    rems = {r.id: r for r in report.remediations}
    if s.top_actions and s.top_actions[0].remediation_id in rems:
        rem = rems[s.top_actions[0].remediation_id]
        label = copy.verification_label(rem.verification, rem.reviewed)
        out.append(f"Top fix: {rem.title} ({copy.effort_label(rem.effort)}). {label}.")
    else:
        out.append("Top fix: nothing urgent.")
    if files:
        out.append("Files:")
        out += [f"  {fmt:<5} {path}" for fmt, path in files.items()]
    stream.write("\n".join(out) + "\n")
    stream.flush()


def _err(message: str) -> None:
    sys.stderr.write(f"pqcheckup: error: {message}\n")


def print_graph(graph: ConnectionGraph, stream: TextIO) -> None:
    """Render a connection-graph scan: the site and each external origin it references."""
    color = _use_color(stream)
    nodes = graph.nodes
    width = max((len(f"{n.host}:{n.port}") for n in nodes), default=0)
    out = [f"Post-Quantum Checkup {constants.VERSION}  connection graph for {graph.primary.host}"]
    for n in nodes:
        name = f"{n.host}:{n.port}".ljust(width)
        tag = "3p " if n.third_party else "   "
        if not n.reachable:
            pq = "unreachable"
        else:
            pq = "post-quantum" if n.post_quantum else "classical only"
        out.append(f"  {_grade(n.grade, color)}  {name}  {tag} {n.source:<10} {pq}")
    not_pq = [n for n in graph.not_pq if n.third_party]
    if not_pq:
        out.append(
            f"Weakest link: {_grade(graph.weakest_grade, color)}  "
            f"({len(not_pq)} of {len(graph.origins)} external origins are not post-quantum)"
        )
    else:
        out.append(
            f"Weakest link: {_grade(graph.weakest_grade, color)}  "
            f"({len(graph.origins)} external origins referenced)"
        )
    stream.write("\n".join(out) + "\n")
    stream.flush()


def _run_graph(args: argparse.Namespace) -> int:
    from pqcheckup import api

    if args.timeout <= 0:
        raise UsageError("--timeout must be greater than 0")
    if args.max_origins < 0:
        raise UsageError("--max-origins must be 0 or more")
    options = ScanOptions(
        tls_port=_port(args.port, "--port"),
        timeout_s=args.timeout,
        ip_policy=IpPolicy.PUBLIC_ONLY if args.public_only else IpPolicy.ANY,
        include_snippets=False,
    )
    graph = api.scan_connection_graph(args.domain, options=options, max_origins=args.max_origins)
    print_graph(graph, sys.stdout)
    if not any(n.reachable for n in graph.nodes):
        _err("nothing could be scanned: every target was unreachable or blocked")
        return EXIT_NOTHING_SCANNED
    return EXIT_OK


# --------------------------------------------------------------------------- main
def _run_mcp() -> int:
    """Same server as the ``pqcheckup-mcp`` script, so ``uvx pqcheckup mcp`` can start it."""
    from pqcheckup.mcp import server

    try:
        server.main()
    except SystemExit as exc:  # the mcp package is missing: show how to install it
        if isinstance(exc.code, str):
            _err(exc.code)
            return EXIT_USAGE
        raise
    return EXIT_OK


def _run(args: argparse.Namespace) -> int:
    if args.command == "graph":
        return _run_graph(args)
    if args.command == "mcp":
        return _run_mcp()

    from pqcheckup import api

    formats = _formats(args.format)
    to_stdout = args.out == "-"
    if to_stdout and len(formats) != 1:
        raise UsageError("--out - needs exactly one --format")
    options = _options(args)
    quiet = args.quiet

    def progress(message: str) -> None:
        if not quiet:
            sys.stderr.write(f"  {message}\n")
            sys.stderr.flush()

    if args.command == "code":
        domains: list[str] = []
        code_path: str | None = args.path
    else:
        domains = list(args.domains)
        code_path = args.code
        if not domains and not code_path:
            raise UsageError("give at least one domain or --code PATH")
    if code_path is not None and not Path(code_path).exists():
        _err(f"code path not found: {code_path}")
        return EXIT_NOTHING_SCANNED

    report = api.scan(domains, code_path=code_path, options=options, progress=progress)

    files: dict[str, Path] = {}
    if to_stdout:
        sys.stdout.write(api.render(report, formats[0]))
        sys.stdout.flush()
    else:
        files = api.write_outputs(report, formats, args.out)
    if not quiet:
        print_summary(report, files, sys.stderr if to_stdout else sys.stdout)

    if nothing_scanned(report):
        _err("nothing could be scanned: every target was unreachable or blocked")
        return EXIT_NOTHING_SCANNED
    if fail_on_hit(report, args.fail_on):
        return EXIT_FAIL_ON
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``pqcheckup`` console script and ``python -m pqcheckup``."""
    parser = build_parser()
    try:
        args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
        if args.command is None:
            parser.print_usage(sys.stderr)
            _err("choose a command: scan, code, graph or mcp")
            return EXIT_USAGE
        return _run(args)
    except SystemExit as exc:  # --version / --help
        return exc.code if isinstance(exc.code, int) else EXIT_OK
    except UsageError as exc:
        parser.print_usage(sys.stderr)
        _err(str(exc))
        return EXIT_USAGE
    except (InvalidTarget, ArchiveRejected, NotADirectoryError) as exc:
        _err(str(exc))
        return EXIT_USAGE
    except FileNotFoundError as exc:
        _err(str(exc))
        return EXIT_NOTHING_SCANNED
    except KeyboardInterrupt:
        _err("interrupted")
        return EXIT_INTERNAL
    except Exception as exc:
        if os.environ.get("PQCHECKUP_DEBUG") == "1":
            traceback.print_exc()
        else:
            kind = "internal error" if not isinstance(exc, PqcheckupError) else type(exc).__name__
            _err(f"{kind}: {exc}. Set PQCHECKUP_DEBUG=1 for the traceback.")
        return EXIT_INTERNAL
