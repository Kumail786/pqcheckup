"""Post-quantum key exchange across the Tranco top 1,000 and the origins their home pages reference.

Run from the repo root::

    .venv/bin/python research/top-sites-2026-12/scan.py [--limit N]

Two phases, both resumable (each result is appended to a JSONL file as soon as it finishes, and a
re-run skips what is already there):

1. ``pages.jsonl``: fetch each domain's home page (``https://domain/``, then ``https://www.domain/``),
   following same-site https redirects, and list the origins its HTML references. Origin discovery
   and "third party" are the SAME functions pqcheckup.com's connection graph uses
   (``pqcheckup.net.discover``), so a reader re-checking a site on /graph gets the same origins
   (the study only raises the per-page cap from 12 to 60).
2. ``endpoints.jsonl``: scan every unique host:port ONCE (each landing host plus every referenced
   origin) with the same engine and grading as pqcheckup.com. Shared third parties are therefore
   contacted once for the whole study, not once per site. HTTP/3 is skipped: it is informational in
   pqcheckup and never changes the verdict or the grade.

Safety: ``IpPolicy.PUBLIC_ONLY`` everywhere, so hosts named in untrusted HTML can never steer a
connection to a private or loopback address. The User-Agent names the study and links to the site.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from pqcheckup.errors import PqcheckupError
from pqcheckup.models import IpPolicy, KexStatus, ScanOptions, TargetSpec
from pqcheckup.net.connect import fetch_https
from pqcheckup.net.discover import extract_origins, is_third_party
from pqcheckup.net.scan import scan_endpoint
from pqcheckup.risk.engine import build_report

HERE = Path(__file__).resolve().parent
LIST_FILE = HERE / "tranco-648YX-top1000.csv"
PAGES = HERE / "pages.jsonl"
ENDPOINTS = HERE / "endpoints.jsonl"

UA = "Mozilla/5.0 (compatible; pqcheckup-research/1.0; +https://pqcheckup.com)"
OPTS = ScanOptions(ip_policy=IpPolicy.PUBLIC_ONLY, http3_probe=False, user_agent=UA)
MAX_ORIGINS = 60
HTML_MAX = 1024 * 1024
MAX_HOPS = 4


def fetch_home(domain: str) -> dict:
    attempts: list[str] = []
    for start in (domain, f"www.{domain}"):
        host, path = start, "/"
        seen: set[tuple[str, str]] = set()
        for _ in range(MAX_HOPS + 1):
            if (host, path) in seen:
                attempts.append(f"{host}{path}: redirect loop")
                break
            seen.add((host, path))
            try:
                resp = fetch_https(host, path, OPTS, max_bytes=HTML_MAX, accept="text/html")
            except (PqcheckupError, OSError) as exc:
                attempts.append(f"{host}{path}: {type(exc).__name__}: {exc}"[:240])
                break
            if resp.status is None:
                attempts.append(f"{host}{path}: {resp.error}"[:240])
                break
            if 300 <= resp.status < 400:
                loc = next((v for k, v in resp.headers if k.lower() == "location"), "")
                absolute = urljoin(f"https://{host}{path}", loc.strip())
                parts = urlsplit(absolute)
                nhost = (parts.hostname or "").lower().rstrip(".")
                if parts.scheme != "https" or not nhost:
                    attempts.append(f"{host}{path}: {resp.status} -> {absolute[:120]}")
                    break
                if is_third_party(domain, nhost):
                    return {
                        "outcome": "offsite_redirect",
                        "landing": host,
                        "status": resp.status,
                        "redirect_to": absolute[:240],
                        "attempts": attempts,
                    }
                npath = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                if any(c in npath for c in " \r\n\t") or len(npath) > 2048:
                    attempts.append(f"{host}{path}: unusable redirect path")
                    break
                host, path = nhost, npath
                continue
            return {
                "outcome": "ok" if 200 <= resp.status < 300 else "http_error",
                "landing": host,
                "status": resp.status,
                "html_bytes": len(resp.body),
                "html": resp.body.decode("utf-8", errors="replace"),
                "attempts": attempts,
            }
    return {"outcome": "no_https", "attempts": attempts}


def page_record(rank: int, domain: str) -> dict:
    t0 = time.monotonic()
    home = fetch_home(domain)
    origins: list[dict] = []
    if home["outcome"] == "ok":
        landing = home["landing"]
        for o in extract_origins(landing, home["html"], max_origins=MAX_ORIGINS):
            origins.append(
                {
                    "host": o.host,
                    "port": o.port,
                    "source": o.source,
                    "kinds": list(o.kinds),
                    "third_party": is_third_party(landing, o.host),
                }
            )
    return {
        "rank": rank,
        "domain": domain,
        "outcome": home["outcome"],
        "landing": home.get("landing"),
        "status": home.get("status"),
        "html_bytes": home.get("html_bytes", 0),
        "redirect_to": home.get("redirect_to"),
        "origins": origins,
        "origins_capped": len(origins) >= MAX_ORIGINS,
        "attempts": home["attempts"],
        "fetch_ms": int((time.monotonic() - t0) * 1000),
    }


def endpoint_record(host: str, port: int) -> dict:
    ep = scan_endpoint(TargetSpec(host=host, port=port), OPTS)
    grade = build_report([ep], None, OPTS).summary.domain_grades.get(f"{host}:{port}")
    tls = ep.tls
    reachable = bool(tls and tls.reachable and tls.kex_status != KexStatus.UNREACHABLE)
    errors = "; ".join(tls.errors[:2])[:300] if tls and tls.errors else None
    return {
        "host": host,
        "port": port,
        "reachable": reachable,
        "kex_status": str(tls.kex_status) if tls else "unreachable",
        "group": tls.preferred_group_name if tls else None,
        "grade": grade.grade.value if grade else "?",
        "platforms": [p.name for p in ep.platforms],
        "error": redact_addresses(ep.error or errors),
        "scanned_at": ep.scanned_at,
        "duration_ms": ep.duration_ms,
    }


_ADDRESS_TOKEN = re.compile(r"[0-9A-Fa-f]*[:.][0-9A-Fa-f:.]*")


def redact_addresses(msg: str | None) -> str | None:
    """Resolved IP addresses show where our resolver sent us: keep them out of published data.

    Only tokens that parse as an IP address (optionally with a ``:port``) are replaced, so TLS
    library texts such as ``routines::unexpected eof`` stay intact."""
    if not msg:
        return msg

    def sub(m: re.Match[str]) -> str:
        tok = m.group(0)
        for cand in (tok, tok.rsplit(":", 1)[0]):
            if len(cand) < 7:
                continue
            try:
                ipaddress.ip_address(cand)
            except ValueError:
                continue
            return "[address]" + tok[len(cand) :]
        return tok

    return _ADDRESS_TOKEN.sub(sub, msg)


def _done(path: Path, key: Callable[[dict], str]) -> set[str]:
    if not path.exists():
        return set()
    return {key(json.loads(line)) for line in path.read_text().splitlines() if line.strip()}


def run_phase(
    label: str,
    items: Iterable[tuple],
    fn: Callable[..., dict],
    out: Path,
    key_of_item: Callable[[tuple], str],
    key_of_rec: Callable[[dict], str],
    workers: int,
    on_error: Callable[[tuple, Exception], dict],
) -> None:
    done = _done(out, key_of_rec)
    todo = [i for i in items if key_of_item(i) not in done]
    print(f"[{label}] {len(done)} already done, {len(todo)} to go", flush=True)
    if not todo:
        return
    t0 = time.monotonic()
    with out.open("a") as fh, ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(fn, *item): item for item in todo}
        for n, fut in enumerate(as_completed(futures), 1):
            item = futures[fut]
            try:
                rec = fut.result()
            except Exception as exc:  # one bad target must never stop the study
                rec = on_error(item, exc)
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            if n % 50 == 0 or n == len(todo):
                print(f"[{label}] {n}/{len(todo)}  {time.monotonic() - t0:.0f}s", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=1000)
    ap.add_argument("--page-workers", type=int, default=16)
    ap.add_argument("--endpoint-workers", type=int, default=24)
    args = ap.parse_args()

    with LIST_FILE.open() as fh:
        domains = [(int(r[0]), r[1].strip().lower()) for r in csv.reader(fh) if r][: args.limit]

    run_phase(
        "pages",
        domains,
        page_record,
        PAGES,
        key_of_item=lambda i: i[1],
        key_of_rec=lambda r: r["domain"],
        workers=args.page_workers,
        on_error=lambda i, e: {
            "rank": i[0],
            "domain": i[1],
            "outcome": "internal_error",
            "origins": [],
            "attempts": [f"{type(e).__name__}: {e}"[:240]],
        },
    )

    wanted = {d for _, d in domains}
    targets: dict[str, tuple[str, int]] = {}
    for line in PAGES.read_text().splitlines():
        rec = json.loads(line)
        if rec["domain"] not in wanted or rec["outcome"] not in ("ok", "http_error"):
            continue
        targets[f"{rec['landing']}:443"] = (rec["landing"], 443)
        for o in rec["origins"]:
            targets[f"{o['host']}:{o['port']}"] = (o["host"], o["port"])

    run_phase(
        "endpoints",
        sorted(targets.values()),
        endpoint_record,
        ENDPOINTS,
        key_of_item=lambda i: f"{i[0]}:{i[1]}",
        key_of_rec=lambda r: f"{r['host']}:{r['port']}",
        workers=args.endpoint_workers,
        on_error=lambda i, e: {
            "host": i[0],
            "port": i[1],
            "reachable": False,
            "kex_status": "internal_error",
            "grade": "?",
            "platforms": [],
            "error": f"{type(e).__name__}: {e}"[:300],
        },
    )
    print("done", flush=True)


if __name__ == "__main__":
    main()
