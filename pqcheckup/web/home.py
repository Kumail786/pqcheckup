"""Real data for the landing page: the deadline ledger, proof numbers and a sample fix.

Nothing here is made up. The ledger lists every deadline in ``knowledge/compliance.toml``, the
same records the result page filters (with no situation chosen it shows every framework we
track), and counts days from today's UTC date with the same arithmetic. The proof numbers are
counted from the knowledge base and the code scanner, and the sample fix is the nginx entry of
``knowledge/remediation.toml``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from functools import cache
from typing import Any
from urllib.parse import urlsplit

from pqcheckup.code.classify import LANGUAGES
from pqcheckup.knowledge import Deadline, load_knowledge
from pqcheckup.report.copy import PLAIN_GRADE_MEANINGS, deadline_when, fmt_date
from pqcheckup.web.views import verification_label

__all__ = [
    "SOON_DAYS",
    "LedgerRow",
    "code_languages",
    "deadline_ledger",
    "grade_scale",
    "home_context",
    "platform_names",
    "proof_numbers",
    "sample_fix",
]

SOON_DAYS = 90
SAMPLE_HOST = "example.com"
_TICKED = re.compile(r"`([^`]+)`")
_JURISDICTION_TAGS = {
    "European Union": "EU",
    "United States": "US",
    "United Kingdom": "UK",
    "Saudi Arabia": "SA",
    "Canada": "CA",
    "Australia": "AU",
}


@dataclass(frozen=True)
class LedgerRow:
    iso: str
    date: str  # "31 Dec 2026"
    date_text: str  # "by end of 2026", or "" when the date is exact
    tag: str  # short jurisdiction tag, e.g. "EU" or "Global"
    jurisdiction: str
    rule: str  # "PCI DSS 12.3.3"
    what: str  # "Cipher-suite and protocol inventory"
    days: int
    when: str  # same wording as the result page and report
    reported: bool
    issued: bool  # an advisory without a deadline ("issued 2 Dec 2026; no new deadline")
    source_host: str
    source_url: str

    @property
    def upcoming(self) -> bool:
        return self.days >= 0

    @property
    def soon(self) -> bool:
        return 0 <= self.days <= SOON_DAYS


def _jurisdiction_tag(jurisdiction: str) -> str:
    if jurisdiction.startswith("Global"):
        return "Global"
    return _JURISDICTION_TAGS.get(jurisdiction, jurisdiction)


def _split_title(title: str) -> tuple[str, str]:
    rule, sep, what = title.partition(": ")
    if not sep:
        return title, ""
    return rule, what[:1].upper() + what[1:]


def _source(d: Deadline) -> tuple[str, str]:
    for s in d.sources:
        url = s.get("url", "")
        if url.startswith("https://"):
            host = (urlsplit(url).hostname or "").removeprefix("www.")
            return host, url
    return "", ""


def deadline_ledger(today: date) -> list[LedgerRow]:
    """Every tracked deadline in date order, with days left counted from ``today``."""
    rows: list[LedgerRow] = []
    for d in sorted(load_knowledge().deadlines, key=lambda d: (d.date, d.id)):
        days = (d.date - today).days
        rule, what = _split_title(d.title)
        host, url = _source(d)
        issued = d.date_text.lower().startswith("issued")
        rows.append(
            LedgerRow(
                iso=d.date.isoformat(),
                date=fmt_date(d.date),
                date_text="" if issued else d.date_text,
                tag=_jurisdiction_tag(d.jurisdiction),
                jurisdiction=d.jurisdiction,
                rule=rule,
                what=what,
                days=days,
                when=deadline_when(d.date.isoformat(), days, d.date_text),
                reported=d.label == "reported",
                issued=issued and days < 0,
                source_host=host,
                source_url=url,
            )
        )
    return rows


@dataclass(frozen=True)
class Proof:
    value: int
    label: str
    note: str  # plain-language context shown under the number


@cache
def proof_numbers() -> tuple[Proof, ...]:
    """Counted, never typed in: deadlines, platforms with their own fix, code languages."""
    kb = load_knowledge()
    platforms = {p for r in kb.remediations.values() for p in r.platforms if p != "*"}
    dated = [d for d in kb.deadlines if not d.date_text.lower().startswith("issued")]
    regions = {d.jurisdiction for d in dated if not d.jurisdiction.startswith("Global")}
    has_pci = any(d.jurisdiction.startswith("Global") for d in dated)
    where = f"In {len(regions)} jurisdictions" + (", plus PCI DSS" if has_pci else "")
    return (
        Proof(len(dated), "regulatory deadlines tracked", where),
        Proof(
            len(platforms),
            "platforms with a specific fix",
            "Web servers, CDNs, clouds and operating systems",
        ),
        Proof(len(LANGUAGES), "languages in the code check", "Plus configs, dependencies and keys"),
        Proof(0, "trackers or third-party scripts", "No analytics, ads or outside code"),
    )


_LANGUAGE_NAMES = {"javascript": "JavaScript", "csharp": "C#", "php": "PHP"}


@cache
def code_languages() -> tuple[str, ...]:
    """Display names of the languages the code scanner reads, in the scanner's order."""
    return tuple(_LANGUAGE_NAMES.get(lang, lang.capitalize()) for lang in LANGUAGES)


@cache
def grade_scale() -> tuple[tuple[str, str], ...]:
    """``(grade, meaning)`` for A to F in plain words, as on the result page."""
    return tuple((g, PLAIN_GRADE_MEANINGS[g]) for g in ("A", "B", "C", "D", "F"))


# Display names for the platforms that have their own fix, best known first. A platform missing
# here is still counted in the proof numbers; it is just not named on the landing page.
_PLATFORM_NAMES = {
    "cloudflare": "Cloudflare",
    "cloudfront": "Amazon CloudFront",
    "aws_elb": "AWS load balancers",
    "azure_front_door": "Azure Front Door",
    "gcp_lb": "Google Cloud load balancing",
    "vercel": "Vercel",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "nginx": "nginx",
    "apache": "Apache",
    "iis": "Microsoft IIS",
    "caddy": "Caddy",
    "haproxy": "HAProxy",
    "traefik": "Traefik",
    "envoy": "Envoy",
    "openssh": "OpenSSH",
}


@cache
def platform_names(limit: int = 12) -> tuple[tuple[str, ...], int]:
    """Up to ``limit`` well-known platforms with their own fix, and how many more there are."""
    kb = load_knowledge()
    platforms = {p for r in kb.remediations.values() for p in r.platforms if p != "*"}
    named = [name for key, name in _PLATFORM_NAMES.items() if key in platforms][:limit]
    return tuple(named), len(platforms) - len(named)


@cache
def sample_fix() -> dict[str, Any] | None:
    """The nginx fix from the remediation knowledge base, shown as a small config diff."""
    rem = load_knowledge().remediations.get("nginx.hybrid")
    if rem is None or not rem.config:
        return None
    added = rem.config.strip()
    removed = ""
    for text in (*rem.pitfalls, *rem.steps):
        for snippet in _TICKED.findall(text):
            if snippet.startswith("ssl_ecdh_curve") and snippet != added:
                removed = snippet
                break
        if removed:
            break
    verify = next((v for v in rem.verify if "{host}" in v), rem.verify[-1] if rem.verify else "")
    return {
        "title": rem.title,
        "file": "nginx.conf",
        "removed": removed,
        "added": added,
        "verify": verify.replace("{host}", SAMPLE_HOST),
        "label": verification_label(rem.verification, rem.reviewed.isoformat()),
        "requires": "OpenSSL 3.5 or newer"
        if any("OpenSSL 3.5 or newer" in t for t in (*rem.steps, *rem.pitfalls))
        else "",
    }


HOME_UPCOMING = 5  # upcoming deadlines shown before "Show all"


def home_context(today: date) -> dict[str, Any]:
    # Advisories without a deadline belong in reports, not in the home ledger.
    ledger = [r for r in deadline_ledger(today) if not r.issued]
    in_force = [r for r in ledger if not r.upcoming]
    upcoming = [r for r in ledger if r.upcoming]
    return {
        "today": fmt_date(today),
        "today_iso": today.isoformat(),
        "ledger": ledger,
        "ledger_main": in_force + upcoming[:HOME_UPCOMING],
        "ledger_more": upcoming[HOME_UPCOMING:],
        "ledger_reviewed": fmt_date(load_knowledge().reviewed),
        "next_deadlines": upcoming[:3],
        "platforms": platform_names(),
        "proof": proof_numbers(),
        "grade_scale": grade_scale(),
        "sample_fix": sample_fix(),
        "soon_days": SOON_DAYS,
    }
