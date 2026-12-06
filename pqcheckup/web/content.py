"""Static copy and choice lists for the web UI (PLAN.md §7.2, §10).

Copy rules: lead with the consequence, short sentences, expand acronyms, never "quantum-safe",
never claim compliance, no prices.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "BUDGETS",
    "COUNTRIES",
    "PROBES",
    "RUBRIC_FALLBACK",
    "SHELF_LIFE",
    "SITUATIONS",
    "frameworks_for",
    "rubric_table",
    "scanning_doc_table",
    "situation_labels",
    "situations_from_frameworks",
]


@dataclass(frozen=True)
class Choice:
    key: str
    label: str
    hint: str = ""


# "Your situation" (SAMA / PCI / EU-DORA / US federal / UK / none) -> FRAMEWORKS ids.
SITUATIONS: tuple[Choice, ...] = (
    Choice("sama", "SAMA", "Saudi banks, finance and payment companies"),
    Choice("pci", "PCI DSS", "you store, process or send card payments"),
    Choice("eu", "EU / DORA", "EU financial firms and the EU post-quantum roadmap"),
    Choice("us-fed", "US federal", "US government agencies and their suppliers"),
    Choice("uk", "UK", "UK National Cyber Security Centre (NCSC) timeline"),
)
_SITUATION_FRAMEWORKS: dict[str, tuple[str, ...]] = {
    "sama": ("sama",),
    "pci": ("pci",),
    "eu": ("dora", "eu"),
    "us-fed": ("us-fed", "cnsa"),
    "uk": ("uk",),
}
_FRAMEWORK_LABELS = {
    "sama": "SAMA",
    "pci": "PCI DSS",
    "dora": "EU / DORA",
    "eu": "EU / DORA",
    "us-fed": "US federal",
    "cnsa": "US federal",
    "uk": "UK",
    "ca": "Canada",
    "au": "Australia",
}


def frameworks_for(situations: Sequence[str]) -> tuple[str, ...]:
    """Form keys -> ``ScanOptions.frameworks`` (``("all",)`` when nothing is chosen)."""
    out: list[str] = []
    for key in situations:
        for fw in _SITUATION_FRAMEWORKS.get(key, ()):
            if fw not in out:
                out.append(fw)
    return tuple(out) or ("all",)


def situations_from_frameworks(frameworks: Sequence[str]) -> list[str]:
    return [k for k, fws in _SITUATION_FRAMEWORKS.items() if set(fws) & set(frameworks)]


def situation_labels(frameworks: Sequence[str]) -> list[str]:
    if not frameworks or "all" in frameworks:
        return []
    labels: list[str] = []
    for fw in frameworks:
        label = _FRAMEWORK_LABELS.get(fw, fw)
        if label not in labels:
            labels.append(label)
    return labels


# Data shelf-life (IMPLEMENTATION_PLAN §8.1): <1y -> 0.5, 1-5 -> 3, 5-10 -> 7.5, 10+ -> 15.
SHELF_LIFE: tuple[tuple[str, str, float | None], ...] = (
    ("", "Not sure", None),
    ("lt1", "Less than 1 year", 0.5),
    ("1-5", "1 to 5 years", 3.0),
    ("5-10", "5 to 10 years", 7.5),
    ("10plus", "More than 10 years", 15.0),
)
SHELF_LIFE_VALUES = {key: value for key, _, value in SHELF_LIFE}

COUNTRIES: tuple[tuple[str, str], ...] = (
    ("PK", "Pakistan"),
    ("SA", "Saudi Arabia"),
    ("AE", "United Arab Emirates"),
    ("QA", "Qatar"),
    ("BH", "Bahrain"),
    ("KW", "Kuwait"),
    ("OM", "Oman"),
    ("other", "Somewhere else"),
)
# The visitor's own budget range (optional audit-form field); these are not our prices.
BUDGETS: tuple[tuple[str, str], ...] = (
    ("lt1k", "Under $1k"),
    ("1-3k", "$1k to $3k"),
    ("3-10k", "$3k to $10k"),
    ("gt10k", "Over $10k"),
    ("unsure", "Not sure yet"),
)

# What one scan sends (IMPLEMENTATION_PLAN §5.3, PLAN §10). Used when docs/scanning.md is absent.
PROBES: tuple[tuple[str, str, str], ...] = (
    (
        "Control handshake",
        "A TLS 1.3 hello offering x25519, then secp256r1 if needed.",
        "Confirms the server speaks TLS 1.3 before any post-quantum test.",
    ),
    (
        "TLS version checks",
        "One TLS 1.2, one TLS 1.1 and one TLS 1.0 hello.",
        "Shows which older versions are still accepted.",
    ),
    (
        "Post-quantum group checks",
        "One TLS 1.3 hello per group: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, "
        "MLKEM512/768/1024 and the obsolete Kyber drafts.",
        "Each stops at the server's first reply (ServerHello or HelloRetryRequest).",
    ),
    (
        "Preference check",
        "Offers X25519MLKEM768 and x25519, like a modern browser.",
        "Records which key exchange the server actually picks.",
    ),
    (
        "Realistic browser hello",
        "One full-size hybrid hello, about 1.4 KB in total, with a real ML-KEM key share "
        "(about 1.2 KB).",
        "Catches firewalls and load balancers that drop large hellos.",
    ),
    (
        "Certificate chain",
        "One normal TLS handshake (a second one, without verification, only if the first fails, "
        "for example because the certificate does not verify).",
        "Reads the certificate chain. Nothing is sent after the handshake.",
    ),
    (
        "Server headers",
        "One HEAD / request.",
        "Identifies the web server, CDN or load balancer so the fix matches your platform.",
    ),
    (
        "HTTP/3 check (only if the site offers it)",
        "One QUIC hello over UDP offering X25519MLKEM768 and x25519; a second one only if the "
        "server picks x25519 or refuses the first.",
        "Shows what browsers using HTTP/3 get. It never changes the grade.",
    ),
    (
        "SSH (only if you ask)",
        "Reads the SSH version line and the key-exchange list on port 22.",
        "Never logs in. Needs your confirmation that you are authorized.",
    ),
)

# PLAN §6, used only while risk.grading.RUBRIC_* are empty.
RUBRIC_FALLBACK: dict[str, list[dict[str, str]]] = {
    "base": [
        {
            "Key exchange": "pq_default",
            "Meaning": "A modern client gets a standard post-quantum hybrid group",
            "Grade": "A",
        },
        {
            "Key exchange": "pq_supported_not_preferred",
            "Meaning": "A post-quantum group works, but the server picks a classical one",
            "Grade": "B",
        },
        {
            "Key exchange": "pq_obsolete_only",
            "Meaning": "Only pre-standard Kyber is supported",
            "Grade": "C",
        },
        {
            "Key exchange": "classical_only",
            "Meaning": "TLS 1.3, but no post-quantum group",
            "Grade": "D",
        },
        {
            "Key exchange": "no_tls13",
            "Meaning": "No TLS 1.3; hybrid key exchange needs TLS 1.3",
            "Grade": "F",
        },
        {
            "Key exchange": "inconclusive / unreachable",
            "Meaning": "The probes could not decide; the reason is shown",
            "Grade": "?",
        },
    ],
    "caps": [
        {"Cap": "CAP-LEGACY-TLS", "Trigger": "TLS 1.0 or 1.1 accepted", "At most": "B"},
        {
            "Cap": "CAP-LARGE-HELLO",
            "Trigger": "The realistic post-quantum hello failed twice while the control worked",
            "At most": "C",
        },
        {
            "Cap": "CAP-CERT-INVALID",
            "Trigger": "Certificate expired, not yet valid, untrusted or wrong name",
            "At most": "C",
        },
        {
            "Cap": "CAP-SSH-NO-PQ",
            "Trigger": "SSH scanned, but no mlkem/sntrup761 key exchange offered",
            "At most": "C",
        },
        {
            "Cap": "CAP-SSH-WEAK",
            "Trigger": "SSH offers SHA-1 key exchange or ssh-dss",
            "At most": "D",
        },
        {
            "Cap": "CAP-CERT-BROKEN",
            "Trigger": "RSA under 2048 bits, DSA, or an MD5/SHA-1 signature in the chain",
            "At most": "F",
        },
    ],
    "code": [
        {
            "Condition": "A critical finding at medium or high confidence (for example a committed "
            "private key, RSA under 2048, DES/3DES/RC4)",
            "Grade": "F",
        },
        {
            "Condition": "A high finding at high confidence (RSA encryption, classical key "
            "agreement, pinned classical group lists)",
            "Grade": "D",
        },
        {
            "Condition": "A high finding at medium confidence, or a medium finding at high "
            "confidence (signatures such as JWT RS256/ES256)",
            "Grade": "C",
        },
        {"Condition": "Any other quantum-vulnerable or weak finding", "Grade": "B"},
        {"Condition": "None of the above in the files we could read", "Grade": "A"},
    ],
}


def _pretty(key: str) -> str:
    return key.replace("_", " ").strip().capitalize() if key.islower() else key


# Internal identifiers that mean nothing to a reader of the public page.
RUBRIC_HIDDEN_KEYS = frozenset({"status", "id"})
RUBRIC_HEADERS = {"max_grade": "Grade at most", "rules": "Report rule IDs"}


def _cell(key: str, value: object) -> str:
    text = str(value)
    if key == "rules":  # "A,B,C" -> "A, B, C" so long id lists wrap
        text = ", ".join(part.strip() for part in text.split(",") if part.strip())
    return text


def rubric_table(rows: Sequence[dict[str, object]]) -> tuple[list[str], list[list[str]]]:
    """Public ``(headers, rows)`` for a ``RUBRIC_*`` list of dicts (keys of the first row).

    Internal status codes and cap ids are left out; rule ids stay (reports and SARIF use them).
    """
    if not rows:
        return [], []
    keys = [k for k in rows[0] if k not in RUBRIC_HIDDEN_KEYS]
    headers = [RUBRIC_HEADERS.get(k, _pretty(k)) for k in keys]
    return headers, [[_cell(k, r.get(k, "")) for k in keys] for r in rows]


_MD_INLINE = re.compile(r"`([^`]{0,400})`|\*\*([^*]{0,400})\*\*")


def _md_cell(text: str) -> str:
    return _MD_INLINE.sub(lambda m: m.group(1) or m.group(2) or "", text).strip()


def scanning_doc_table(path: Path | None = None) -> tuple[list[str], list[list[str]]] | None:
    """The first Markdown table under a heading mentioning "probe" in ``docs/scanning.md``.

    Returns ``None`` when the file (absent from installed wheels) or such a table is missing.
    Cells are plain text; the template escapes them.
    """
    if path is None:
        path = Path(__file__).resolve().parents[2] / "docs" / "scanning.md"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    in_section = False
    table: list[list[str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            if table:
                break
            in_section = "probe" in stripped.lower()
            continue
        if not in_section:
            continue
        if stripped.startswith("|"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
                continue
            table.append([_md_cell(c) for c in cells])
        elif table:
            break
    if len(table) < 2:
        return None
    width = len(table[0])
    return table[0], [(row + [""] * width)[:width] for row in table[1:]]
