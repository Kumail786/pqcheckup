"""Knowledge files: algorithms, compliance deadlines and the remediation KB (workstream C).

``load_knowledge()`` reads ``algorithms.toml``, ``compliance.toml`` and ``remediation.toml`` from
this package, validates them and caches the result (IMPLEMENTATION_PLAN.md §7.1). Any problem
raises :class:`pqcheckup.errors.KnowledgeError`; the knowledge base never loads half-valid.

``fingerprints.toml`` belongs to workstream A and ``packages.toml`` to workstream B; they are not
read here.

Validation rules
----------------
* Every ``constants.ALGORITHM_IDS`` / ``constants.REMEDIATION_IDS`` entry is defined, and nothing
  else is.
* Remediation ``verification`` is ``"V"`` or ``"S"``. ``"U"`` (unverified) is rejected: unverified
  advice never ships.
* ``V`` entries need at least one ``https://`` source. Every entry needs a ``reviewed`` date.
* Compliance ``verification`` is ``primary`` or ``secondary``; secondary entries render
  "(reported)".
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date
from functools import cache
from importlib import resources
from types import MappingProxyType
from typing import Any

from pqcheckup import constants
from pqcheckup.errors import KnowledgeError
from pqcheckup.models import Category

__all__ = [
    "ALGORITHM_KINDS",
    "CBOM_FUNCTIONS",
    "CBOM_PRIMITIVES",
    "DEADLINE_CATEGORIES",
    "EFFORTS",
    "QUANTUM_STATUSES",
    "Algorithm",
    "Deadline",
    "Knowledge",
    "Remediation",
    "load_knowledge",
    "parse_algorithms",
    "parse_compliance",
    "parse_remediations",
    "read_toml",
]

ALGORITHM_KINDS = frozenset(
    {"kem", "key_agree", "signature", "pke", "cipher", "hash", "mac", "protocol", "other"}
)
QUANTUM_STATUSES = frozenset({"broken", "weakened", "resistant", "classically_broken"})
# CycloneDX 1.6 algorithmProperties enums (bom-1.6.schema.json).
CBOM_PRIMITIVES = frozenset(
    {
        "drbg",
        "mac",
        "block-cipher",
        "stream-cipher",
        "signature",
        "hash",
        "pke",
        "xof",
        "kdf",
        "key-agree",
        "kem",
        "ae",
        "combiner",
        "other",
        "unknown",
    }
)
CBOM_FUNCTIONS = frozenset(
    {
        "generate",
        "keygen",
        "encrypt",
        "decrypt",
        "digest",
        "tag",
        "keyderive",
        "sign",
        "verify",
        "encapsulate",
        "decapsulate",
        "other",
        "unknown",
    }
)
CBOM_MODES = frozenset({"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"})
DEADLINE_CATEGORIES = frozenset({"inventory", "kex", "sig", "tls_version"})
EFFORTS = frozenset({"config", "provider", "upgrade", "replace"})
_RULE_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]*$")
_WHEN_KEYS = frozenset({"platform", "version_lt"})


# --------------------------------------------------------------------------- records
@dataclass(frozen=True)
class Algorithm:
    id: str
    name: str
    aliases: tuple[str, ...]
    kind: str
    quantum: str
    category: str
    tls_groups: tuple[int, ...]
    oids: tuple[str, ...]
    nist: str
    cbom: Mapping[str, Any]
    sources: tuple[str, ...]


@dataclass(frozen=True)
class Deadline:
    id: str
    framework: str
    jurisdiction: str
    date: date
    date_text: str
    title: str
    requirement: str
    applies_to: str
    categories: tuple[str, ...]
    verification: str  # primary | secondary
    sources: tuple[Mapping[str, str], ...]

    @property
    def label(self) -> str:
        return "reported" if self.verification == "secondary" else ""


@dataclass(frozen=True)
class Remediation:
    id: str
    title: str
    platforms: tuple[str, ...]  # PLATFORM_KEYS and/or "*" (generic fallback)
    applies_to: tuple[str, ...]
    when: Mapping[str, str]
    effort: str
    verification: str  # V | S
    reviewed: date
    steps: tuple[str, ...]
    config: str | None
    config_lang: str | None
    config_verification: str | None
    verify: tuple[str, ...]
    pitfalls: tuple[str, ...]
    sources: tuple[Mapping[str, str], ...]

    @property
    def is_generic(self) -> bool:
        return "*" in self.platforms


@dataclass(frozen=True)
class Knowledge:
    algorithms: Mapping[str, Algorithm]
    deadlines: tuple[Deadline, ...]
    remediations: Mapping[str, Remediation]
    reviewed: str  # ISO date: the oldest "reviewed" date across the three files
    _by_group: Mapping[int, str] = field(default_factory=dict, repr=False)

    def algorithm_for_group(self, code: int) -> Algorithm | None:
        """The algorithm entry that owns TLS group ``code`` (``None`` if unknown)."""
        alg_id = self._by_group.get(code)
        return self.algorithms[alg_id] if alg_id else None

    def remediation(self, rem_id: str) -> Remediation:
        try:
            return self.remediations[rem_id]
        except KeyError as exc:
            raise KnowledgeError(f"unknown remediation id {rem_id!r}") from exc

    def deadline(self, deadline_id: str) -> Deadline:
        for d in self.deadlines:
            if d.id == deadline_id:
                return d
        raise KnowledgeError(f"unknown deadline id {deadline_id!r}")


# --------------------------------------------------------------------------- helpers
def _fail(where: str, msg: str) -> KnowledgeError:
    return KnowledgeError(f"{where}: {msg}")


def _req_str(entry: Mapping[str, Any], key: str, where: str, *, allow_empty: bool = False) -> str:
    value = entry.get(key)
    if not isinstance(value, str):
        raise _fail(where, f"{key!r} must be a string")
    if not allow_empty and not value.strip():
        raise _fail(where, f"{key!r} must not be empty")
    return value


def _opt_str(entry: Mapping[str, Any], key: str, where: str) -> str | None:
    value = entry.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise _fail(where, f"{key!r} must be a non-empty string when present")
    return value


def _str_list(entry: Mapping[str, Any], key: str, where: str, *, required: bool = False) -> tuple:
    value = entry.get(key, None if required else [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise _fail(where, f"{key!r} must be a list of non-empty strings")
    return tuple(value)


def _date(entry: Mapping[str, Any], key: str, where: str) -> date:
    value = entry.get(key)
    if isinstance(value, date):
        return value
    raise _fail(where, f"{key!r} must be a TOML date (YYYY-MM-DD)")


def _sources(entry: Mapping[str, Any], where: str) -> tuple[Mapping[str, str], ...]:
    raw = entry.get("sources", [])
    if not isinstance(raw, list):
        raise _fail(where, "'sources' must be a list of {title, url} tables")
    out = []
    for i, src in enumerate(raw):
        if not isinstance(src, dict) or not isinstance(src.get("title"), str):
            raise _fail(where, f"sources[{i}] needs a string 'title'")
        url = src.get("url", "")
        if not isinstance(url, str) or (url and not url.startswith(("https://", "http://"))):
            raise _fail(where, f"sources[{i}].url must be an http(s) URL or empty")
        out.append(MappingProxyType({"title": src["title"], "url": url}))
    return tuple(out)


def _unique_ids(entries: Iterable[Mapping[str, Any]], kind: str) -> None:
    seen: set[str] = set()
    for e in entries:
        ident = e.get("id")
        if ident in seen:
            raise KnowledgeError(f"{kind}: duplicate id {ident!r}")
        seen.add(ident)  # type: ignore[arg-type]


def _version_tuple(text: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", text)
    if not parts:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(p) for p in parts[:4])


def version_lt(found: str, bound: str) -> bool:
    """``True`` if dotted version ``found`` sorts before ``bound`` (``"3.0.13" < "3.5.0"``)."""
    a, b = _version_tuple(found), _version_tuple(bound)
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) < b + (0,) * (width - len(b))


# --------------------------------------------------------------------------- algorithms
def parse_algorithms(data: Mapping[str, Any]) -> dict[str, Algorithm]:
    entries = data.get("algorithm")
    if not isinstance(entries, list) or not entries:
        raise KnowledgeError("algorithms.toml: no [[algorithm]] entries")
    _unique_ids(entries, "algorithms.toml")
    categories = {c.value for c in Category}
    out: dict[str, Algorithm] = {}
    for entry in entries:
        where = f"algorithms.toml[{entry.get('id', '?')}]"
        alg_id = _req_str(entry, "id", where)
        if alg_id not in constants.ALGORITHM_IDS:
            raise _fail(where, "id is not in constants.ALGORITHM_IDS")
        kind = _req_str(entry, "kind", where)
        if kind not in ALGORITHM_KINDS:
            raise _fail(where, f"kind {kind!r} not in {sorted(ALGORITHM_KINDS)}")
        quantum = _req_str(entry, "quantum", where)
        if quantum not in QUANTUM_STATUSES:
            raise _fail(where, f"quantum {quantum!r} not in {sorted(QUANTUM_STATUSES)}")
        category = _req_str(entry, "category", where)
        if category not in categories:
            raise _fail(where, f"category {category!r} is not a Category value")
        groups = entry.get("tls_groups", [])
        if not isinstance(groups, list) or not all(g in constants.TLS_GROUPS for g in groups):
            raise _fail(where, "tls_groups must list codes from constants.TLS_GROUPS")
        cbom = entry.get("cbom", {})
        if not isinstance(cbom, dict):
            raise _fail(where, "cbom must be a table")
        primitive = cbom.get("primitive")
        if primitive not in CBOM_PRIMITIVES:
            raise _fail(where, f"cbom.primitive {primitive!r} is not a CycloneDX 1.6 primitive")
        funcs = cbom.get("functions", [])
        if not isinstance(funcs, list) or not set(funcs) <= CBOM_FUNCTIONS:
            raise _fail(where, "cbom.functions must be CycloneDX 1.6 cryptoFunctions")
        level = cbom.get("nist_q_level")
        if level is not None and (not isinstance(level, int) or not 0 <= level <= 6):
            raise _fail(where, "cbom.nist_q_level must be an int 0-6")
        classical = cbom.get("classical_level")
        if classical is not None and (not isinstance(classical, int) or classical < 0):
            raise _fail(where, "cbom.classical_level must be a non-negative int")
        if cbom.get("mode") is not None and cbom["mode"] not in CBOM_MODES:
            raise _fail(where, "cbom.mode must be a CycloneDX 1.6 mode")
        sources = _str_list(entry, "sources", where)
        if any(not s.startswith("https://") for s in sources):
            raise _fail(where, "algorithm sources must be https URLs")
        out[alg_id] = Algorithm(
            id=alg_id,
            name=entry.get("name") or alg_id,
            aliases=_str_list(entry, "aliases", where),
            kind=kind,
            quantum=quantum,
            category=category,
            tls_groups=tuple(groups),
            oids=_str_list(entry, "oids", where),
            nist=_req_str(entry, "nist", where, allow_empty=True),
            cbom=MappingProxyType(dict(cbom)),
            sources=sources,
        )
    missing = [a for a in constants.ALGORITHM_IDS if a not in out]
    if missing:
        raise KnowledgeError(f"algorithms.toml: missing ALGORITHM_IDS {missing}")
    owners: dict[int, str] = {}
    for alg in out.values():
        for code in alg.tls_groups:
            if code in owners:
                raise KnowledgeError(
                    f"algorithms.toml: TLS group 0x{code:04x} claimed by {owners[code]!r} "
                    f"and {alg.id!r}"
                )
            owners[code] = alg.id
    return out


# --------------------------------------------------------------------------- compliance
def parse_compliance(data: Mapping[str, Any]) -> tuple[Deadline, ...]:
    entries = data.get("deadline")
    if not isinstance(entries, list) or not entries:
        raise KnowledgeError("compliance.toml: no [[deadline]] entries")
    _unique_ids(entries, "compliance.toml")
    out = []
    for entry in entries:
        where = f"compliance.toml[{entry.get('id', '?')}]"
        framework = _req_str(entry, "framework", where)
        if framework not in constants.FRAMEWORKS:
            raise _fail(where, f"framework {framework!r} not in constants.FRAMEWORKS")
        verification = _req_str(entry, "verification", where)
        if verification not in {"primary", "secondary"}:
            raise _fail(where, "verification must be 'primary' or 'secondary'")
        cats = _str_list(entry, "categories", where, required=True)
        if not cats or not set(cats) <= DEADLINE_CATEGORIES:
            raise _fail(where, f"categories must be a non-empty subset of {DEADLINE_CATEGORIES}")
        sources = _sources(entry, where)
        if not any(s["url"].startswith("https://") for s in sources):
            raise _fail(where, "needs at least one https source")
        out.append(
            Deadline(
                id=_req_str(entry, "id", where),
                framework=framework,
                jurisdiction=_req_str(entry, "jurisdiction", where),
                date=_date(entry, "date", where),
                date_text=_req_str(entry, "date_text", where, allow_empty=True),
                title=_req_str(entry, "title", where),
                requirement=_req_str(entry, "requirement", where),
                applies_to=_req_str(entry, "applies_to", where),
                categories=cats,
                verification=verification,
                sources=sources,
            )
        )
    return tuple(sorted(out, key=lambda d: (d.date, d.id)))


# --------------------------------------------------------------------------- remediation
def parse_remediations(data: Mapping[str, Any]) -> dict[str, Remediation]:
    entries = data.get("remediation")
    if not isinstance(entries, list) or not entries:
        raise KnowledgeError("remediation.toml: no [[remediation]] entries")
    _unique_ids(entries, "remediation.toml")
    platform_keys = {*constants.PLATFORM_KEYS, "*"}
    out: dict[str, Remediation] = {}
    for entry in entries:
        where = f"remediation.toml[{entry.get('id', '?')}]"
        rem_id = _req_str(entry, "id", where)
        if rem_id not in constants.REMEDIATION_IDS:
            raise _fail(where, "id is not in constants.REMEDIATION_IDS")
        verification = _req_str(entry, "verification", where)
        if verification == "U":
            raise _fail(where, "verification 'U' (unverified) must never ship")
        if verification not in {"V", "S"}:
            raise _fail(where, "verification must be 'V' or 'S'")
        if "reviewed" not in entry:
            raise _fail(where, "'reviewed' date is required")
        reviewed = _date(entry, "reviewed", where)
        platforms = _str_list(entry, "platforms", where, required=True)
        if not platforms or not set(platforms) <= platform_keys:
            raise _fail(where, "platforms must be PLATFORM_KEYS and/or '*'")
        applies_to = _str_list(entry, "applies_to", where)
        bad = [r for r in applies_to if not _RULE_ID_RE.match(r)]
        if bad:
            raise _fail(where, f"applies_to has malformed rule ids {bad}")
        when = entry.get("when", {})
        if not isinstance(when, dict) or not set(when) <= _WHEN_KEYS:
            raise _fail(where, f"when may only use keys {sorted(_WHEN_KEYS)}")
        if when and (set(when) != _WHEN_KEYS or when["platform"] not in constants.PLATFORM_KEYS):
            raise _fail(where, "when needs both 'platform' (a PLATFORM_KEY) and 'version_lt'")
        if when:
            _version_tuple(when["version_lt"])
        effort = _req_str(entry, "effort", where)
        if effort not in EFFORTS:
            raise _fail(where, f"effort must be one of {sorted(EFFORTS)}")
        config = _opt_str(entry, "config", where)
        config_lang = _opt_str(entry, "config_lang", where)
        config_verification = _opt_str(entry, "config_verification", where)
        if config is not None:
            if config_verification not in {"V", "S"}:
                raise _fail(where, "a config snippet needs config_verification 'V' or 'S'")
            if verification == "S" and config_verification == "V":
                raise _fail(where, "an S entry cannot carry a V snippet")
        elif config_verification is not None or config_lang is not None:
            raise _fail(where, "config_lang/config_verification without config")
        sources = _sources(entry, where)
        if verification == "V" and not any(s["url"].startswith("https://") for s in sources):
            raise _fail(where, "V entries need at least one https source")
        steps = _str_list(entry, "steps", where, required=True)
        if not steps:
            raise _fail(where, "steps must not be empty")
        out[rem_id] = Remediation(
            id=rem_id,
            title=_req_str(entry, "title", where),
            platforms=platforms,
            applies_to=applies_to,
            when=MappingProxyType(dict(when)),
            effort=effort,
            verification=verification,
            reviewed=reviewed,
            steps=steps,
            config=config,
            config_lang=config_lang,
            config_verification=config_verification,
            verify=_str_list(entry, "verify", where),
            pitfalls=_str_list(entry, "pitfalls", where),
            sources=sources,
        )
    missing = [r for r in constants.REMEDIATION_IDS if r not in out]
    if missing:
        raise KnowledgeError(f"remediation.toml: missing REMEDIATION_IDS {missing}")
    # Keep the order of REMEDIATION_IDS: selection ties break on it.
    return {rid: out[rid] for rid in constants.REMEDIATION_IDS}


# --------------------------------------------------------------------------- loading
def read_toml(name: str) -> dict[str, Any]:
    """Parse one knowledge file shipped in this package."""
    try:
        text = resources.files(__name__).joinpath(name).read_text(encoding="utf-8")
    except (FileNotFoundError, OSError) as exc:
        raise KnowledgeError(f"cannot read knowledge file {name}: {exc}") from exc
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise KnowledgeError(f"{name}: invalid TOML: {exc}") from exc


def _file_reviewed(data: Mapping[str, Any], name: str) -> date:
    value = data.get("reviewed")
    if not isinstance(value, date):
        raise KnowledgeError(f"{name}: top-level 'reviewed' date is required")
    return value


def build_knowledge(
    algorithms: Mapping[str, Any], compliance: Mapping[str, Any], remediation: Mapping[str, Any]
) -> Knowledge:
    """Validate three parsed TOML documents and assemble a :class:`Knowledge`."""
    algs = parse_algorithms(algorithms)
    deadlines = parse_compliance(compliance)
    rems = parse_remediations(remediation)
    reviewed = min(
        [
            _file_reviewed(algorithms, "algorithms.toml"),
            _file_reviewed(compliance, "compliance.toml"),
            _file_reviewed(remediation, "remediation.toml"),
            *(r.reviewed for r in rems.values()),
        ]
    )
    by_group = {code: a.id for a in algs.values() for code in a.tls_groups}
    return Knowledge(
        algorithms=MappingProxyType(algs),
        deadlines=deadlines,
        remediations=MappingProxyType(rems),
        reviewed=reviewed.isoformat(),
        _by_group=MappingProxyType(by_group),
    )


@cache
def load_knowledge() -> Knowledge:
    """Load and validate the shipped knowledge files (cached for the process)."""
    return build_knowledge(
        read_toml("algorithms.toml"), read_toml("compliance.toml"), read_toml("remediation.toml")
    )
