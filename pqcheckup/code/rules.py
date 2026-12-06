"""Rule loading and validation (IMPLEMENTATION_PLAN.md §6.2).

Rules live in ``pqcheckup/rules/code/*.toml`` (``[[rule]]`` code rules) and
``pqcheckup/rules/config/*.toml`` (``[[rule]]`` with ``kind = "config"``). ``load_rules()`` parses
them with ``tomllib``, validates every field, lints every regex for ReDoS risk, compiles each
pattern once and caches the result. Any problem raises ``pqcheckup.errors.RuleError`` listing every
issue.

``when`` conditions use a tiny grammar parsed with a regex, never ``eval``:
``NAME (<|<=|>|>=|==|!=) INT`` · ``NAME in ['a', 'b']`` (case-insensitive) · ``NAME matches 're'``.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from re import _constants as sre_c  # type: ignore[attr-defined]
from re import _parser as sre_parse  # type: ignore[attr-defined]
from typing import Any

from pqcheckup import constants
from pqcheckup.code.classify import LANGUAGES
from pqcheckup.errors import RuleError
from pqcheckup.models import Category, Confidence, Severity

__all__ = [
    "BUILTIN_RULES",
    "CONFIG_CHECKS",
    "CONFIG_TYPES",
    "CodeRule",
    "Condition",
    "ConfigRule",
    "Extract",
    "Override",
    "RuleSet",
    "known_rule_ids",
    "lint_regex",
    "load_rules",
    "parse_condition",
]

SCHEMA_VERSION = 1
CONFIG_TYPES = ("nginx", "apache", "haproxy", "ssh", "openssl", "terraform")
CONFIG_CHECKS = (
    "list_lacks_all",
    "list_contains_any",
    "value_matches",
    "int_lt",
    "missing_in_block",
)
_ID_RE = re.compile(r"^[A-Z0-9-]{3,60}$")
_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,40}$")
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,40})\}")

#: Rule ids emitted by code paths rather than TOML (keys, certificates, manifests).
BUILTIN_RULES: dict[str, str] = {
    "KEY-PRIVATE-COMMITTED": "Private key committed to the repository",
    "KEY-PRIVATE-ENCRYPTED": "Encrypted private key committed to the repository",
    "KEYSTORE-PRESENT": "Keystore committed to the repository",
    "KEY-WEAK": "Weak key (RSA under 2048 bits, or DSA)",
    "KEY-QV": "Quantum-vulnerable key",
    "KEY-PQ": "Post-quantum key",
    "CERT-FILE-WEAK": "Weak certificate (SHA-1/MD5 signature or small RSA key)",
    "CERT-FILE-QV-SIG": "Certificate with a quantum-vulnerable signature",
    "DEP-QV": "Dependency provides quantum-vulnerable algorithms",
    "DEP-WEAK": "Dependency provides weak or broken algorithms",
    "DEP-PQ": "Dependency provides post-quantum algorithms",
    "DEP-PYCA-PRE-PQ": "cryptography older than 47 (no ML-KEM / ML-DSA)",
    "TOOLCHAIN-GO-PRE-124": "Go version below 1.24 (no crypto/mlkem, no default hybrid TLS)",
}

# ------------------------------------------------------------------------------------- ReDoS lint
_REPEATS = {sre_c.MAX_REPEAT, sre_c.MIN_REPEAT}
if hasattr(sre_c, "POSSESSIVE_REPEAT"):
    _REPEATS.add(sre_c.POSSESSIVE_REPEAT)
_MAX_BOUND = 5000
_MAX_OUTER_FOR_NESTED = 10


def _max_inner_repeat(items: Iterable[tuple[Any, Any]]) -> int:
    """Largest ``max`` of any repetition nested inside ``items`` (0 if none)."""
    best = 0
    for op, av in items:
        if op in _REPEATS:
            best = max(best, av[1], _max_inner_repeat(av[2]))
        elif op == sre_c.SUBPATTERN:
            best = max(best, _max_inner_repeat(av[-1]))
        elif op == sre_c.BRANCH:
            for branch in av[1]:
                best = max(best, _max_inner_repeat(branch))
        elif op in (sre_c.ASSERT, sre_c.ASSERT_NOT):
            best = max(best, _max_inner_repeat(av[1]))
        elif hasattr(sre_c, "ATOMIC_GROUP") and op == sre_c.ATOMIC_GROUP:
            best = max(best, _max_inner_repeat(av))
    return best


def _lint_items(items: Iterable[tuple[Any, Any]], problems: list[str]) -> None:
    for op, av in items:
        if op in _REPEATS:
            _lo, hi, body = av
            body_list = list(body)
            if hi == sre_c.MAXREPEAT:
                if len(body_list) == 1 and body_list[0][0] == sre_c.ANY:
                    problems.append(
                        "'.*' / '.+' is not allowed; use a bounded class like [^\\n]{0,N}"
                    )
                elif (len(body_list) == 1 and body_list[0][0] == sre_c.NOT_LITERAL) or (
                    len(body_list) == 1
                    and body_list[0][0] == sre_c.IN
                    and any(o == sre_c.NEGATE for o, _ in body_list[0][1])
                ):
                    problems.append("unbounded negated class ([^x]* / [^x]+); bound it with {0,N}")
                else:
                    problems.append("unbounded repetition (*, +, {n,}); use {0,N}")
            elif hi > _MAX_BOUND:
                problems.append(f"repetition bound {hi} exceeds {_MAX_BOUND}")
            inner = _max_inner_repeat(body_list)
            if hi > 1 and inner > 1 and (hi > _MAX_OUTER_FOR_NESTED or inner == sre_c.MAXREPEAT):
                problems.append("nested quantified group (outer bound must be <= 10)")
            _lint_items(body_list, problems)
        elif op == sre_c.SUBPATTERN:
            _lint_items(av[-1], problems)
        elif op == sre_c.BRANCH:
            for branch in av[1]:
                _lint_items(branch, problems)
        elif op in (sre_c.ASSERT, sre_c.ASSERT_NOT):
            _lint_items(av[1], problems)
        elif op in (sre_c.GROUPREF, sre_c.GROUPREF_EXISTS):
            problems.append("backreferences are not allowed")
        elif hasattr(sre_c, "ATOMIC_GROUP") and op == sre_c.ATOMIC_GROUP:
            _lint_items(av, problems)


def lint_regex(pattern: str) -> list[str]:
    """ReDoS problems in ``pattern`` (empty list = OK). Invalid regexes are reported too.

    Rejected: ``.*``/``.+``, unbounded negated classes, any unbounded repetition, bounds over
    5,000, nested quantified groups whose outer bound exceeds 10, and backreferences.
    """
    if len(pattern) > 2000:
        return ["pattern longer than 2000 characters"]
    try:
        parsed = sre_parse.parse(pattern)
    except re.error as exc:
        return [f"invalid regex: {exc}"]
    problems: list[str] = []
    _lint_items(parsed, problems)
    return sorted(set(problems))


# ------------------------------------------------------------------------------------- conditions
_COND_CMP = re.compile(r"^\s*([a-z_][a-z0-9_]{0,40})\s*(<=|>=|==|!=|<|>)\s*(-?\d{1,12})\s*$")
_COND_IN = re.compile(r"^\s*([a-z_][a-z0-9_]{0,40})\s+in\s+\[(.{0,2000})\]\s*$")
_COND_MATCHES = re.compile(r"^\s*([a-z_][a-z0-9_]{0,40})\s+matches\s+'(.{1,1000})'\s*$")
_LIST_ITEM = re.compile(r"\s*'([^'\n]{0,200})'\s*(?:,|$)")


@dataclass(frozen=True)
class Condition:
    name: str
    op: str  # < <= > >= == != in matches
    number: int | None = None
    choices: tuple[str, ...] = ()
    regex: re.Pattern[str] | None = None
    text: str = ""

    def holds(self, captures: Mapping[str, int | str]) -> bool:
        if self.name not in captures:
            return False
        value = captures[self.name]
        if self.op == "in":
            return str(value).lower() in self.choices
        if self.op == "matches":
            return self.regex is not None and self.regex.search(str(value)) is not None
        try:
            left = value if isinstance(value, int) else int(str(value).strip())
        except ValueError:
            return False
        right = self.number if self.number is not None else 0
        return {
            "<": left < right,
            "<=": left <= right,
            ">": left > right,
            ">=": left >= right,
            "==": left == right,
            "!=": left != right,
        }[self.op]


def parse_condition(text: str) -> Condition:
    """Parse a ``when`` condition (see module docstring). Raises ``RuleError``."""
    m = _COND_CMP.match(text)
    if m:
        return Condition(name=m[1], op=m[2], number=int(m[3]), text=text)
    m = _COND_IN.match(text)
    if m:
        body = m[2]
        items: list[str] = []
        pos = 0
        while pos < len(body):
            if not body[pos:].strip():
                break
            item = _LIST_ITEM.match(body, pos)
            if item is None:
                raise RuleError(f"bad list in condition {text!r}")
            items.append(item[1].lower())
            pos = item.end()
        if not items:
            raise RuleError(f"empty list in condition {text!r}")
        return Condition(name=m[1], op="in", choices=tuple(items), text=text)
    m = _COND_MATCHES.match(text)
    if m:
        problems = lint_regex(m[2])
        if problems:
            raise RuleError(f"condition regex {m[2]!r}: {'; '.join(problems)}")
        return Condition(name=m[1], op="matches", regex=re.compile(m[2]), text=text)
    raise RuleError(f"unparseable condition {text!r}")


# ------------------------------------------------------------------------------------- dataclasses
@dataclass(frozen=True)
class Extract:
    name: str
    type: str  # int | str
    source: str  # named group of the rule pattern, or "" for the whole match
    patterns: tuple[re.Pattern[str], ...]

    def apply(self, match: re.Match[str]) -> int | str | None:
        if self.source:
            if self.source not in match.re.groupindex:
                return None
            text = match.group(self.source)
        else:
            text = match.group(0)
        if text is None:
            return None
        for pat in self.patterns:
            found = pat.search(text)
            if found is None:
                continue
            raw = found.group(1) if found.re.groups >= 1 else found.group(0)
            if raw is None:
                continue
            raw = raw.strip()
            if self.type == "int":
                try:
                    return int(raw)
                except ValueError:
                    continue
            return raw
        return None


@dataclass(frozen=True)
class Override:
    condition: Condition
    severity: Severity | None = None
    category: Category | None = None
    confidence: Confidence | None = None
    algorithm: str | None = None
    title: str | None = None
    message: str | None = None
    remediation: tuple[str, ...] | None = None


@dataclass(frozen=True)
class CodeRule:
    id: str
    title: str
    languages: tuple[str, ...]
    category: Category
    severity: Severity
    confidence: Confidence
    algorithm: str
    keywords: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]
    message: str
    remediation: tuple[str, ...]
    requires_any: tuple[re.Pattern[str], ...] = ()
    references: tuple[str, ...] = ()
    extracts: tuple[Extract, ...] = ()
    overrides: tuple[Override, ...] = ()
    source: str = ""


@dataclass(frozen=True)
class ConfigRule:
    id: str
    title: str
    config_types: tuple[str, ...]
    category: Category
    severity: Severity
    confidence: Confidence
    algorithm: str
    directives: tuple[str, ...]  # lower-case
    check: str
    message: str
    remediation: tuple[str, ...]
    arg0: tuple[str, ...] = ()  # lower-case; first argument must be one of these
    option: str | None = None  # value is the token after this keyword in the arguments
    tokens: tuple[str, ...] = ()  # lower-case
    split: re.Pattern[str] | None = None
    strip_chars: str = ""
    ignore_values: tuple[str, ...] = ()  # lower-case whole values that mean "library default"
    skip_prefixes: tuple[str, ...] = ()  # e.g. "+", "^", "-" in OpenSSH lists
    patterns: tuple[re.Pattern[str], ...] = ()  # value_matches: any pattern matches
    negate: bool = False  # value_matches: fire when NO pattern matches
    threshold: int | None = None  # int_lt
    block: str | None = None  # enclosing block / section / Terraform resource type
    block_match: tuple[tuple[str, re.Pattern[str]], ...] = ()  # missing_in_block preconditions
    references: tuple[str, ...] = ()
    source: str = ""


@dataclass(frozen=True)
class RuleSet:
    code: tuple[CodeRule, ...]
    config: tuple[ConfigRule, ...]

    def for_language(self, lang: str) -> tuple[CodeRule, ...]:
        return _by_language(self)[lang]

    def keywords(self, lang: str) -> tuple[str, ...]:
        return _keywords(self)[lang]

    def for_config(self, config_type: str) -> tuple[ConfigRule, ...]:
        return tuple(r for r in self.config if config_type in r.config_types)

    def ids(self) -> list[str]:
        return [r.id for r in self.code] + [r.id for r in self.config]


@cache
def _by_language(rs: RuleSet) -> dict[str, tuple[CodeRule, ...]]:
    return {lang: tuple(r for r in rs.code if lang in r.languages) for lang in LANGUAGES}


@cache
def _keywords(rs: RuleSet) -> dict[str, tuple[str, ...]]:
    out: dict[str, tuple[str, ...]] = {}
    for lang, rules in _by_language(rs).items():
        out[lang] = tuple(sorted({k for r in rules for k in r.keywords}))
    return out


# ------------------------------------------------------------------------------------- validation
_CODE_KEYS = {
    "id",
    "title",
    "languages",
    "category",
    "severity",
    "confidence",
    "algorithm",
    "keywords",
    "patterns",
    "message",
    "remediation",
    "requires_any",
    "references",
    "extract",
    "when",
}
_CODE_REQUIRED = _CODE_KEYS - {"requires_any", "references", "extract", "when"}
_CONFIG_KEYS = {
    "id",
    "kind",
    "config_types",
    "title",
    "category",
    "severity",
    "confidence",
    "algorithm",
    "directive",
    "arg0",
    "option",
    "check",
    "tokens",
    "split",
    "strip_chars",
    "ignore_values",
    "skip_prefixes",
    "pattern",
    "negate",
    "threshold",
    "block",
    "block_match",
    "message",
    "remediation",
    "references",
}
_CONFIG_REQUIRED = {
    "id",
    "kind",
    "config_types",
    "title",
    "category",
    "severity",
    "confidence",
    "algorithm",
    "directive",
    "check",
    "message",
    "remediation",
}
_WHEN_KEYS = {
    "condition",
    "severity",
    "category",
    "confidence",
    "algorithm",
    "title",
    "message",
    "remediation",
}


class _Errors:
    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, where: str, msg: str) -> None:
        self.items.append(f"{where}: {msg}")


def _str(
    raw: Mapping[str, Any], key: str, where: str, err: _Errors, *, required: bool = True
) -> str:
    value = raw.get(key)
    if value is None:
        if required:
            err.add(where, f"missing {key!r}")
        return ""
    if not isinstance(value, str) or not value.strip():
        err.add(where, f"{key!r} must be a non-empty string")
        return ""
    return value


def _str_list(
    raw: Mapping[str, Any],
    key: str,
    where: str,
    err: _Errors,
    *,
    required: bool = True,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    value = raw.get(key)
    if value is None:
        if required:
            err.add(where, f"missing {key!r}")
        return ()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        err.add(where, f"{key!r} must be a list of non-empty strings")
        return ()
    if required and not value and not allow_empty:
        err.add(where, f"{key!r} must not be empty")
    return tuple(value)


def _enum(enum: Any, raw: Mapping[str, Any], key: str, where: str, err: _Errors) -> Any:
    value = raw.get(key)
    try:
        return enum(value)
    except ValueError:
        err.add(where, f"{key!r}={value!r} is not one of {[e.value for e in enum]}")
        return None


def _compile(pattern: str, where: str, err: _Errors) -> re.Pattern[str] | None:
    problems = lint_regex(pattern)
    if problems:
        err.add(where, f"regex {pattern!r}: {'; '.join(problems)}")
        return None
    return re.compile(pattern)


def _compile_all(patterns: Iterable[str], where: str, err: _Errors) -> tuple[re.Pattern[str], ...]:
    out = []
    for p in patterns:
        c = _compile(p, where, err)
        if c is not None:
            out.append(c)
    return tuple(out)


def _check_algorithm(value: str, where: str, err: _Errors) -> None:
    if value not in constants.ALGORITHM_IDS:
        err.add(where, f"algorithm {value!r} is not in constants.ALGORITHM_IDS")


def _check_remediation(ids: Iterable[str], where: str, err: _Errors) -> None:
    for rid in ids:
        if rid not in constants.REMEDIATION_IDS:
            err.add(where, f"remediation {rid!r} is not in constants.REMEDIATION_IDS")


def _check_placeholders(text: str, names: set[str], where: str, err: _Errors) -> None:
    for name in _PLACEHOLDER.findall(text):
        if name not in names:
            err.add(where, f"message placeholder {{{name}}} is not a capture or extract name")


def _parse_code_rule(raw: Mapping[str, Any], source: str, err: _Errors) -> CodeRule | None:
    rid = raw.get("id") if isinstance(raw.get("id"), str) else "?"
    where = f"{source}:{rid}"
    unknown = set(raw) - _CODE_KEYS
    if unknown:
        err.add(where, f"unknown keys {sorted(unknown)}")
    for key in sorted(_CODE_REQUIRED - set(raw)):
        err.add(where, f"missing {key!r}")
    if not _ID_RE.match(str(rid)):
        err.add(where, "id must match ^[A-Z0-9-]+$")
    title = _str(raw, "title", where, err)
    message = _str(raw, "message", where, err)
    algorithm = _str(raw, "algorithm", where, err)
    _check_algorithm(algorithm, where, err)
    languages = _str_list(raw, "languages", where, err)
    for lang in languages:
        if lang not in LANGUAGES:
            err.add(where, f"unknown language {lang!r}")
    keywords = _str_list(raw, "keywords", where, err)
    for kw in keywords:
        if kw != kw.lower():
            err.add(where, f"keyword {kw!r} must be lower-case")
    remediation = _str_list(raw, "remediation", where, err, allow_empty=True)
    _check_remediation(remediation, where, err)
    patterns = _compile_all(_str_list(raw, "patterns", where, err), where, err)
    requires = _compile_all(_str_list(raw, "requires_any", where, err, required=False), where, err)
    references = _str_list(raw, "references", where, err, required=False)
    for url in references:
        if not url.startswith("https://"):
            err.add(where, f"reference {url!r} must be an https URL")
    category = _enum(Category, raw, "category", where, err)
    severity = _enum(Severity, raw, "severity", where, err)
    confidence = _enum(Confidence, raw, "confidence", where, err)

    group_names: set[str] = set()
    for pat in patterns:
        group_names |= set(pat.groupindex)
    extracts: list[Extract] = []
    for i, ex in enumerate(raw.get("extract", []) or []):
        ew = f"{where}.extract[{i}]"
        if not isinstance(ex, dict) or set(ex) - {"name", "type", "source", "patterns"}:
            err.add(ew, "extract needs only name, type, source, patterns")
            continue
        name = _str(ex, "name", ew, err)
        if name and not _NAME_RE.match(name):
            err.add(ew, f"bad extract name {name!r}")
        etype = ex.get("type", "str")
        if etype not in ("int", "str"):
            err.add(ew, "type must be 'int' or 'str'")
        src = ex.get("source", "")
        if not isinstance(src, str) or (src and src not in group_names):
            err.add(ew, f"source {src!r} is not a named group of the rule's patterns")
            src = ""
        pats = _compile_all(_str_list(ex, "patterns", ew, err), ew, err)
        extracts.append(Extract(name=name, type=str(etype), source=src, patterns=pats))
    capture_names = group_names | {e.name for e in extracts}
    _check_placeholders(message, capture_names, where, err)

    overrides: list[Override] = []
    for i, wh in enumerate(raw.get("when", []) or []):
        ww = f"{where}.when[{i}]"
        if not isinstance(wh, dict):
            err.add(ww, "when must be a table")
            continue
        if set(wh) - _WHEN_KEYS:
            err.add(ww, f"unknown keys {sorted(set(wh) - _WHEN_KEYS)}")
        try:
            cond = parse_condition(_str(wh, "condition", ww, err))
        except RuleError as exc:
            err.add(ww, str(exc))
            continue
        if cond.name not in capture_names:
            err.add(ww, f"condition uses {cond.name!r}, which is not a capture or extract")
        ov_alg = wh.get("algorithm")
        if ov_alg is not None:
            _check_algorithm(str(ov_alg), ww, err)
        ov_rem = wh.get("remediation")
        if ov_rem is not None:
            _check_remediation(_str_list(wh, "remediation", ww, err, allow_empty=True), ww, err)
        ov_msg = wh.get("message")
        if ov_msg is not None:
            _check_placeholders(str(ov_msg), capture_names, ww, err)
        overrides.append(
            Override(
                condition=cond,
                severity=_enum(Severity, wh, "severity", ww, err) if "severity" in wh else None,
                category=_enum(Category, wh, "category", ww, err) if "category" in wh else None,
                confidence=(
                    _enum(Confidence, wh, "confidence", ww, err) if "confidence" in wh else None
                ),
                algorithm=str(ov_alg) if ov_alg is not None else None,
                title=str(wh["title"]) if "title" in wh else None,
                message=str(ov_msg) if ov_msg is not None else None,
                remediation=tuple(ov_rem) if isinstance(ov_rem, list) else None,
            )
        )
    if None in (category, severity, confidence):
        return None
    return CodeRule(
        id=str(rid),
        title=title,
        languages=languages,
        category=category,
        severity=severity,
        confidence=confidence,
        algorithm=algorithm,
        keywords=keywords,
        patterns=patterns,
        message=message,
        remediation=remediation,
        requires_any=requires,
        references=references,
        extracts=tuple(extracts),
        overrides=tuple(overrides),
        source=source,
    )


def _parse_config_rule(raw: Mapping[str, Any], source: str, err: _Errors) -> ConfigRule | None:
    rid = raw.get("id") if isinstance(raw.get("id"), str) else "?"
    where = f"{source}:{rid}"
    unknown = set(raw) - _CONFIG_KEYS
    if unknown:
        err.add(where, f"unknown keys {sorted(unknown)}")
    for key in sorted(_CONFIG_REQUIRED - set(raw)):
        err.add(where, f"missing {key!r}")
    if raw.get("kind") != "config":
        err.add(where, "config rules need kind = 'config'")
    if not _ID_RE.match(str(rid)):
        err.add(where, "id must match ^[A-Z0-9-]+$")
    title = _str(raw, "title", where, err)
    message = _str(raw, "message", where, err)
    algorithm = _str(raw, "algorithm", where, err)
    _check_algorithm(algorithm, where, err)
    config_types = _str_list(raw, "config_types", where, err)
    for ct in config_types:
        if ct not in CONFIG_TYPES:
            err.add(where, f"unknown config type {ct!r}")
    directives = tuple(d.lower() for d in _str_list(raw, "directive", where, err))
    check = raw.get("check")
    if check not in CONFIG_CHECKS:
        err.add(where, f"check {check!r} is not one of {CONFIG_CHECKS}")
    remediation = _str_list(raw, "remediation", where, err, allow_empty=True)
    _check_remediation(remediation, where, err)
    references = _str_list(raw, "references", where, err, required=False)
    tokens = tuple(t.lower() for t in _str_list(raw, "tokens", where, err, required=False))
    split_raw = raw.get("split")
    split = _compile(split_raw, where, err) if isinstance(split_raw, str) else None
    patterns = _compile_all(_str_list(raw, "pattern", where, err, required=False), where, err)
    threshold = raw.get("threshold")
    if threshold is not None and (isinstance(threshold, bool) or not isinstance(threshold, int)):
        err.add(where, "threshold must be an integer")
        threshold = None
    block = raw.get("block")
    if block is not None and not isinstance(block, str):
        err.add(where, "block must be a string")
        block = None
    block_match: list[tuple[str, re.Pattern[str]]] = []
    bm_raw = raw.get("block_match", {}) or {}
    if not isinstance(bm_raw, dict):
        err.add(where, "block_match must be a table of directive = regex")
        bm_raw = {}
    for key, pat in bm_raw.items():
        compiled = _compile(str(pat), where, err)
        if compiled is not None:
            block_match.append((str(key).lower(), compiled))
    if check in ("list_lacks_all", "list_contains_any") and (not tokens or split is None):
        err.add(where, f"{check} needs tokens and split")
    if check == "value_matches" and not patterns:
        err.add(where, "value_matches needs pattern")
    if check == "int_lt" and threshold is None:
        err.add(where, "int_lt needs threshold")
    if check == "missing_in_block" and not block:
        err.add(where, "missing_in_block needs block")
    category = _enum(Category, raw, "category", where, err)
    severity = _enum(Severity, raw, "severity", where, err)
    confidence = _enum(Confidence, raw, "confidence", where, err)
    if None in (category, severity, confidence) or check not in CONFIG_CHECKS:
        return None
    option = raw.get("option")
    return ConfigRule(
        id=str(rid),
        title=title,
        config_types=config_types,
        category=category,
        severity=severity,
        confidence=confidence,
        algorithm=algorithm,
        directives=directives,
        check=str(check),
        message=message,
        remediation=remediation,
        arg0=tuple(a.lower() for a in _str_list(raw, "arg0", where, err, required=False)),
        option=str(option).lower() if option else None,
        tokens=tokens,
        split=split,
        strip_chars=str(raw.get("strip_chars", "")),
        ignore_values=tuple(
            v.lower() for v in _str_list(raw, "ignore_values", where, err, required=False)
        ),
        skip_prefixes=_str_list(raw, "skip_prefixes", where, err, required=False),
        patterns=patterns,
        negate=bool(raw.get("negate", False)),
        threshold=threshold,
        block=block,
        block_match=tuple(block_match),
        references=references,
        source=source,
    )


def _iter_rule_files(root: Traversable) -> list[tuple[str, Traversable]]:
    out: list[tuple[str, Traversable]] = []
    for sub in ("code", "config"):
        folder = root / sub
        if not folder.is_dir():
            continue
        for item in sorted(folder.iterdir(), key=lambda t: t.name):
            if item.name.endswith(".toml"):
                out.append((f"{sub}/{item.name}", item))
    return out


def _load(root: Traversable) -> RuleSet:
    err = _Errors()
    code: list[CodeRule] = []
    config: list[ConfigRule] = []
    files = _iter_rule_files(root)
    if not files:
        raise RuleError(f"no rule files under {root}")
    for name, item in files:
        try:
            data = tomllib.loads(item.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            err.add(name, f"TOML error: {exc}")
            continue
        if data.get("schema_version") != SCHEMA_VERSION:
            err.add(name, f"schema_version must be {SCHEMA_VERSION}")
        if set(data) - {"schema_version", "rule"}:
            err.add(
                name, f"unknown top-level keys {sorted(set(data) - {'schema_version', 'rule'})}"
            )
        rules = data.get("rule", [])
        if not isinstance(rules, list) or not rules:
            err.add(name, "needs at least one [[rule]]")
            continue
        for raw in rules:
            if not isinstance(raw, dict):
                err.add(name, "[[rule]] entries must be tables")
                continue
            if name.startswith("config/"):
                rule_c = _parse_config_rule(raw, name, err)
                if rule_c is not None:
                    config.append(rule_c)
            else:
                if raw.get("kind", "code") != "code":
                    err.add(name, f"{raw.get('id')}: config rules belong under rules/config/")
                    continue
                rule = _parse_code_rule(raw, name, err)
                if rule is not None:
                    code.append(rule)
    seen: dict[str, str] = {}
    for rid, src in [(r.id, r.source) for r in code] + [(r.id, r.source) for r in config]:
        if rid in seen:
            err.add(src, f"duplicate rule id {rid} (also in {seen[rid]})")
        elif rid in BUILTIN_RULES:
            err.add(src, f"rule id {rid} is reserved for a built-in rule")
        seen[rid] = src
    if err.items:
        raise RuleError("invalid rules:\n  " + "\n  ".join(err.items))
    return RuleSet(code=tuple(code), config=tuple(config))


@cache
def _default_rules() -> RuleSet:
    return _load(resources.files("pqcheckup") / "rules")


def load_rules(rules_dir: str | Path | None = None) -> RuleSet:
    """Load, validate and compile every rule file (cached for the packaged rules)."""
    if rules_dir is None:
        return _default_rules()
    return _load(Path(rules_dir))


def known_rule_ids() -> frozenset[str]:
    """Every rule id the code scanner can emit (TOML rules plus built-in key/manifest rules)."""
    return frozenset(load_rules().ids()) | frozenset(BUILTIN_RULES)
