"""Dependency manifests (IMPLEMENTATION_PLAN.md §6.5).

Parses ``package.json``, ``composer.json`` (JSON); ``requirements*.txt``, ``go.mod`` (lines);
``pyproject.toml``, ``Cargo.toml`` (``tomllib``); ``pom.xml`` (``xml.etree``, ≤1 MB, DTDs refused);
``build.gradle(.kts)``, ``Gemfile``, ``Podfile``, ``Package.swift``, ``*.csproj`` (regex).

Each dependency is looked up in ``pqcheckup/knowledge/packages.toml``. A manifest hit proves a
library is *available*, not which algorithm is *used*, so ``DEP-QV``/``DEP-WEAK`` are low severity.
Toolchain facts: ``TOOLCHAIN-GO-PRE-124`` (``go`` directive < 1.24) and ``DEP-PYCA-PRE-PQ``
(``cryptography`` pinned below 47).
"""

from __future__ import annotations

import bisect
import fnmatch
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache, lru_cache
from importlib import resources
from typing import Any

from pqcheckup import constants
from pqcheckup.code.limits import MAX_FINDINGS_PER_RULE_PER_FILE
from pqcheckup.errors import KnowledgeError
from pqcheckup.models import (
    Category,
    Confidence,
    Context,
    Finding,
    Location,
    Severity,
    make_finding_id,
)

__all__ = ["Dependency", "Package", "load_packages", "parse_manifest", "scan_manifest"]

ECOSYSTEMS = (
    "pypi",
    "npm",
    "go",
    "maven",
    "rubygems",
    "composer",
    "cargo",
    "cocoapods",
    "swiftpm",
    "nuget",
)
SIGNALS = ("qv", "weak", "pq")
_MANIFEST_ECOSYSTEM = {
    "npm": "npm",
    "composer": "composer",
    "requirements": "pypi",
    "pyproject": "pypi",
    "go": "go",
    "cargo": "cargo",
    "maven": "maven",
    "gradle": "maven",
    "gemfile": "rubygems",
    "podfile": "cocoapods",
    "swiftpm": "swiftpm",
    "csproj": "nuget",
}
MAX_POM_BYTES = 2**20


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str  # version or specifier text ("" when unpinned)
    line: int
    snippet: str
    dev: bool = False


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str  # lower-case; may contain * wildcards
    signal: str  # qv | weak | pq
    algorithms: tuple[str, ...]
    note: str
    remediation: tuple[str, ...]
    pq_from_version: str | None = None


# ----------------------------------------------------------------------------------- knowledge
def _validate_package(raw: dict[str, Any], i: int) -> Package:
    where = f"packages.toml package[{i}]"
    allowed = {
        "ecosystem",
        "name",
        "signal",
        "algorithms",
        "note",
        "remediation",
        "pq_from_version",
    }
    if set(raw) - allowed:
        raise KnowledgeError(f"{where}: unknown keys {sorted(set(raw) - allowed)}")
    eco, name, signal = raw.get("ecosystem"), raw.get("name"), raw.get("signal")
    if eco not in ECOSYSTEMS:
        raise KnowledgeError(f"{where}: ecosystem {eco!r} not in {ECOSYSTEMS}")
    if not isinstance(name, str) or not name:
        raise KnowledgeError(f"{where}: name required")
    if signal not in SIGNALS:
        raise KnowledgeError(f"{where}: signal {signal!r} not in {SIGNALS}")
    algs = raw.get("algorithms", [])
    if (
        not isinstance(algs, list)
        or not algs
        or any(a not in constants.ALGORITHM_IDS for a in algs)
    ):
        raise KnowledgeError(f"{where} ({name}): algorithms must be ALGORITHM_IDS entries")
    note = raw.get("note", "")
    if not isinstance(note, str) or not note:
        raise KnowledgeError(f"{where} ({name}): note required")
    rem = raw.get("remediation", [])
    if not isinstance(rem, list) or any(r not in constants.REMEDIATION_IDS for r in rem):
        raise KnowledgeError(f"{where} ({name}): remediation must be REMEDIATION_IDS entries")
    pq_from = raw.get("pq_from_version")
    if pq_from is not None and not isinstance(pq_from, str):
        raise KnowledgeError(f"{where} ({name}): pq_from_version must be a string")
    return Package(eco, name.lower(), signal, tuple(algs), note, tuple(rem), pq_from)


@cache
def load_packages() -> tuple[Package, ...]:
    """Load and validate ``knowledge/packages.toml`` (cached). Raises ``KnowledgeError``."""
    text = (resources.files("pqcheckup") / "knowledge" / "packages.toml").read_text("utf-8")
    data = tomllib.loads(text)
    if data.get("schema_version") != 1:
        raise KnowledgeError("packages.toml: schema_version must be 1")
    entries = data.get("package", [])
    pkgs = tuple(_validate_package(raw, i) for i, raw in enumerate(entries))
    seen: set[tuple[str, str]] = set()
    for p in pkgs:
        if (p.ecosystem, p.name) in seen:
            raise KnowledgeError(f"packages.toml: duplicate {p.ecosystem}:{p.name}")
        seen.add((p.ecosystem, p.name))
    return pkgs


def _normalize(ecosystem: str, name: str) -> str:
    n = name.strip().lower()
    if ecosystem == "pypi":
        n = re.sub(r"[-_.]{1,10}", "-", n)
    return n


@cache
def _package_index() -> tuple[dict[tuple[str, str], Package], tuple[Package, ...]]:
    """(exact (ecosystem, normalized name) → package, wildcard packages in file order)."""
    exact: dict[tuple[str, str], Package] = {}
    wild: list[Package] = []
    for pkg in load_packages():
        if "*" in pkg.name:
            wild.append(pkg)
        else:
            exact.setdefault((pkg.ecosystem, _normalize(pkg.ecosystem, pkg.name)), pkg)
    return exact, tuple(wild)


@lru_cache(maxsize=4096)
def _lookup(ecosystem: str, name: str) -> Package | None:
    n = _normalize(ecosystem, name[:300])
    exact, wild = _package_index()
    hit = exact.get((ecosystem, n))
    if hit is not None:
        return hit
    for pkg in wild:
        if pkg.ecosystem == ecosystem and fnmatch.fnmatchcase(n, pkg.name):
            return pkg
    return None


# ----------------------------------------------------------------------------------- parsing
class _Locator:
    """Line numbers for dependency names, in linear time over a whole manifest.

    Dependencies come in file order within a section, so each search continues from the previous
    hit (``str.find`` on the whole text, then a bisect over newline offsets). ``restart`` moves
    the cursor back to a section start. A needle missing after the cursor falls back to a search
    from the section start at most ``_MAX_FALLBACKS`` times, then reports line 1.
    """

    _MAX_FALLBACKS = 64

    def __init__(self, text: str) -> None:
        self.text = text
        self.lines = text.split("\n")
        self._nl: list[int] | None = None
        self.start = 0
        self.cursor = 0
        self.fallbacks = 0

    def line_at(self, offset: int) -> int:
        if self._nl is None:
            nl: list[int] = []
            pos = self.text.find("\n")
            while pos >= 0:
                nl.append(pos)
                pos = self.text.find("\n", pos + 1)
            self._nl = nl
        return bisect.bisect_left(self._nl, offset) + 1

    def restart(self, offset: int = 0) -> None:
        self.start = self.cursor = max(offset, 0)

    def offset_of(self, needle: str) -> int:
        return self.text.find(needle)

    def find(self, needle: str) -> int:
        pos = self.text.find(needle, self.cursor)
        if pos < 0 and self.cursor > self.start and self.fallbacks < self._MAX_FALLBACKS:
            self.fallbacks += 1
            pos = self.text.find(needle, self.start)
        if pos < 0:
            return 1
        self.cursor = pos + 1  # a repeated name maps to its next occurrence
        return self.line_at(pos)

    def snip(self, line: int) -> str:
        return _snip(self.lines, line)


def _snip(lines: list[str], line: int) -> str:
    return lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""


def _parse_json_deps(text: str, sections: dict[str, bool], ecosystem: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    loc = _Locator(text)
    deps = []
    for section, dev in sections.items():
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        loc.restart(loc.offset_of(f'"{section}"'))
        for name, ver in block.items():
            if not isinstance(name, str):
                continue
            line = loc.find(f'"{name}"')
            deps.append(
                Dependency(
                    ecosystem,
                    name,
                    str(ver) if isinstance(ver, str) else "",
                    line,
                    loc.snip(line),
                    dev,
                )
            )
    return deps


_REQ_LINE = re.compile(
    r"^\s{0,10}([A-Za-z0-9][A-Za-z0-9._-]{0,100})(\[[^\]]{0,100}\])?\s{0,5}([<>=!~][^;#]{0,200})?"
)


def _parse_requirements(text: str) -> list[Dependency]:
    deps = []
    for i, raw in enumerate(text.split("\n"), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:", "file:")):
            continue
        m = _REQ_LINE.match(line)
        if m:
            spec = (m[3] or "").strip()
            deps.append(Dependency("pypi", m[1], spec, i, raw.strip()[:200]))
    return deps


_PEP508 = re.compile(
    r"^\s{0,10}([A-Za-z0-9][A-Za-z0-9._-]{0,100})\s{0,5}(\[[^\]]{0,100}\])?\s{0,5}"
    r"\(?\s{0,5}([<>=!~][^;]{0,200})?"
)


def _parse_pyproject(text: str) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    loc = _Locator(text)
    deps: list[Dependency] = []

    def add_pep508(items: Iterable[Any], dev: bool) -> None:
        loc.restart()
        for item in items:
            if not isinstance(item, str):
                continue
            m = _PEP508.match(item)
            if m:
                line = loc.find(m[1])
                deps.append(
                    Dependency(
                        "pypi",
                        m[1],
                        (m[3] or "").strip().rstrip(")"),
                        line,
                        loc.snip(line),
                        dev,
                    )
                )

    def add_poetry(table: Any, dev: bool) -> None:
        if not isinstance(table, dict):
            return
        loc.restart()
        for name, spec in table.items():
            if name.lower() == "python":
                continue
            ver = (
                spec
                if isinstance(spec, str)
                else (spec.get("version", "") if isinstance(spec, dict) else "")
            )
            line = loc.find(name)
            deps.append(Dependency("pypi", name, str(ver), line, loc.snip(line), dev))

    project = data.get("project", {})
    if isinstance(project, dict):
        add_pep508(project.get("dependencies", []) or [], False)
        for extra in (project.get("optional-dependencies", {}) or {}).values():
            if isinstance(extra, list):
                add_pep508(extra, False)
    for group in (data.get("dependency-groups", {}) or {}).values():
        if isinstance(group, list):
            add_pep508(group, True)
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        add_poetry(poetry.get("dependencies"), False)
        add_poetry(poetry.get("dev-dependencies"), True)
        for grp in (poetry.get("group", {}) or {}).values():
            if isinstance(grp, dict):
                add_poetry(grp.get("dependencies"), True)
    return deps


def _parse_cargo(text: str) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    loc = _Locator(text)
    deps: list[Dependency] = []

    def add(table: Any, dev: bool) -> None:
        if not isinstance(table, dict):
            return
        loc.restart()
        for name, spec in table.items():
            ver = (
                spec
                if isinstance(spec, str)
                else (spec.get("version", "") if isinstance(spec, dict) else "")
            )
            line = loc.find(name)
            deps.append(Dependency("cargo", name, str(ver), line, loc.snip(line), dev))

    for key, dev in (
        ("dependencies", False),
        ("dev-dependencies", True),
        ("build-dependencies", True),
    ):
        add(data.get(key), dev)
    for tgt in (data.get("target", {}) or {}).values():
        if isinstance(tgt, dict):
            add(tgt.get("dependencies"), False)
    return deps


_GO_DIRECTIVE = re.compile(r"^go\s{1,5}(\d{1,3})\.(\d{1,4})(?:\.\d{1,4})?\s{0,5}$")
_GO_REQ = re.compile(
    r"^(?:require\s{1,5})?([a-z0-9][A-Za-z0-9._~/-]{1,300})\s{1,5}(v[0-9][^\s]{0,80})"
)


def _parse_gomod(text: str) -> tuple[list[Dependency], tuple[int, int, int] | None]:
    deps: list[Dependency] = []
    go: tuple[int, int, int] | None = None
    in_require = False
    for i, raw in enumerate(text.split("\n"), start=1):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        gm = _GO_DIRECTIVE.match(line)
        if gm:
            go = (int(gm[1]), int(gm[2]), i)
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if in_require or line.startswith("require "):
            m = _GO_REQ.match(line)
            if m:
                # "// indirect" means pulled in by another module, not a dev-only dependency.
                deps.append(Dependency("go", m[1], m[2], i, raw.strip()[:200], False))
    return deps, go


def _parse_pom(text: str) -> list[Dependency]:
    if len(text) > MAX_POM_BYTES or "<!DOCTYPE" in text or "<!ENTITY" in text:
        return []  # entity expansion needs a DTD; refusing DTDs defuses XML bombs
    try:
        root = ET.fromstring(text)  # noqa: S314 - DTD/entities refused above; no external fetch
    except ET.ParseError:
        return []
    loc = _Locator(text)
    deps = []
    for el in root.iter():
        if not el.tag.endswith("dependency"):
            continue
        fields: dict[str, str] = {}
        for child in el:
            tag = child.tag.rsplit("}", 1)[-1]
            fields[tag] = (child.text or "").strip()
        group, artifact = fields.get("groupId", ""), fields.get("artifactId", "")
        if not artifact:
            continue
        line = loc.find(f"<artifactId>{artifact}</artifactId>")
        deps.append(
            Dependency(
                "maven",
                f"{group}:{artifact}",
                fields.get("version", ""),
                line,
                loc.snip(line),
                fields.get("scope", "") == "test",
            )
        )
    return deps


_GRADLE = re.compile(
    r"""\b(implementation|api|compile|compileOnly|runtimeOnly|testImplementation|"""
    r"""androidTestImplementation|kapt|annotationProcessor)\s{0,3}\(?\s{0,3}["']"""
    r"""([A-Za-z0-9_.-]{1,100}):([A-Za-z0-9_.-]{1,100})(?::([A-Za-z0-9_.+-]{1,60}))?["']"""
)
_GEM = re.compile(
    r"""^\s{0,10}gem\s{1,5}["']([A-Za-z0-9_.-]{1,100})["'](?:\s{0,5},\s{0,5}["']([^"']{1,60})["'])?"""
)
_POD = re.compile(
    r"""^\s{0,10}pod\s{1,5}["']([A-Za-z0-9_.+/-]{1,100})["'](?:\s{0,5},\s{0,5}["']([^"']{1,60})["'])?"""
)
_SWIFTPM = re.compile(
    r"""\.package\s{0,3}\([^)]{0,300}?url:\s{0,3}"([^"]{1,300})"(?:[^)]{0,200}?(?:from|exact):\s{0,3}"([^"]{1,40})")?"""
)
_CSPROJ = re.compile(
    r"""<PackageReference\s{1,10}Include\s{0,3}=\s{0,3}"([^"]{1,200})"(?:\s{1,10}Version\s{0,3}=\s{0,3}"([^"]{0,60})")?"""
)


def _regex_deps(text: str, ecosystem: str) -> list[Dependency]:
    lines = text.split("\n")
    deps: list[Dependency] = []
    for i, line in enumerate(lines, start=1):
        if ecosystem == "maven":
            for m in _GRADLE.finditer(line):
                deps.append(
                    Dependency(
                        "maven",
                        f"{m[2]}:{m[3]}",
                        m[4] or "",
                        i,
                        line.strip()[:200],
                        m[1].startswith(("test", "androidTest")),
                    )
                )
        elif ecosystem == "rubygems":
            m = _GEM.match(line)
            if m:
                deps.append(Dependency("rubygems", m[1], m[2] or "", i, line.strip()[:200]))
        elif ecosystem == "cocoapods":
            m = _POD.match(line)
            if m:
                deps.append(
                    Dependency("cocoapods", m[1].split("/")[0], m[2] or "", i, line.strip()[:200])
                )
        elif ecosystem == "swiftpm":
            for m in _SWIFTPM.finditer(line):
                name = m[1].rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
                deps.append(Dependency("swiftpm", name, m[2] or "", i, line.strip()[:200]))
        elif ecosystem == "nuget":
            for m in _CSPROJ.finditer(line):
                deps.append(Dependency("nuget", m[1], m[2] or "", i, line.strip()[:200]))
    return deps


def parse_manifest(manifest: str, text: str) -> tuple[list[Dependency], dict[str, Any]]:
    """Dependencies plus facts (``go_version``) from a manifest of kind ``manifest``."""
    facts: dict[str, Any] = {}
    if manifest == "npm":
        return _parse_json_deps(
            text,
            {
                "dependencies": False,
                "devDependencies": True,
                "peerDependencies": False,
                "optionalDependencies": False,
            },
            "npm",
        ), facts
    if manifest == "composer":
        return _parse_json_deps(text, {"require": False, "require-dev": True}, "composer"), facts
    if manifest == "requirements":
        return _parse_requirements(text), facts
    if manifest == "pyproject":
        return _parse_pyproject(text), facts
    if manifest == "cargo":
        return _parse_cargo(text), facts
    if manifest == "go":
        deps, go = _parse_gomod(text)
        if go is not None:
            facts["go_version"] = go
        return deps, facts
    if manifest == "maven":
        return _parse_pom(text), facts
    eco = _MANIFEST_ECOSYSTEM.get(manifest)
    if eco is None:
        return [], facts
    return _regex_deps(text, eco), facts


# ----------------------------------------------------------------------------------- findings
_VERSION = re.compile(r"(\d{1,6})(?:\.(\d{1,6}))?(?:\.(\d{1,6}))?")
_CLAUSE = re.compile(r"^\s{0,5}(===|==|~=|<=|>=|!=|<|>|\^|~)?\s{0,5}v?(\d[0-9.]{0,30})")


def _ver(text: str) -> tuple[int, int, int] | None:
    m = _VERSION.search(text)
    if not m:
        return None
    return int(m[1]), int(m[2] or 0), int(m[3] or 0)


def caps_below(spec: str, major: int) -> bool:
    """True when the version spec cannot reach ``major``.0.0 (``==46.0.3``, ``<47``, ``^46``)."""
    limit = (major, 0, 0)
    for clause in spec.split(","):
        m = _CLAUSE.match(clause)
        if not m:
            continue
        op = m[1] or "=="
        v = _ver(m[2])
        if v is None:
            continue
        if op in ("==", "===", "~", "^", "~=") and v < limit:
            if op == "~=" and m[2].count(".") == 0:
                continue
            return True
        if (op == "<" and v <= limit) or (op == "<=" and v < limit):
            return True
    return False


def _finding(
    rule_id: str,
    title: str,
    category: Category,
    severity: Severity,
    confidence: Confidence,
    algorithm: str | None,
    message: str,
    remediation: Iterable[str],
    dep: Dependency | None,
    path: str,
    line: int,
    snippet: str,
    context: Context,
    target: str,
    evidence: dict[str, str],
    include_snippets: bool,
    tags: list[str],
) -> Finding:
    if context not in (Context.PROD, Context.CONFIG, Context.MANIFEST):
        order = list(constants.SEVERITY_ORDER)
        if order.index(severity.value) > order.index("low"):
            severity = Severity.LOW
    return Finding(
        id=make_finding_id(rule_id, target, path, line, dep.name if dep else ""),
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        context=context,
        target=target,
        location=Location(path=path, line=line),
        algorithm=algorithm,
        message=message,
        evidence={k: v for k, v in evidence.items() if v},
        snippet=snippet if include_snippets and snippet else None,
        remediation_ids=list(remediation),
        tags=tags,
    )


def _take(per_rule: Counter[str], capped: Counter[str] | None, rule_id: str) -> bool:
    """Count one more finding of ``rule_id``; False (and counted as capped) past the cap."""
    if per_rule[rule_id] >= MAX_FINDINGS_PER_RULE_PER_FILE:
        if capped is not None:
            capped[rule_id] += 1
        return False
    per_rule[rule_id] += 1
    return True


def scan_manifest(
    rel_path: str,
    manifest: str,
    text: str,
    *,
    context: Context,
    target: str,
    include_snippets: bool,
    capped: Counter[str] | None = None,
) -> list[Finding]:
    """Findings for one manifest; at most ``MAX_FINDINGS_PER_RULE_PER_FILE`` per rule (the rest
    are counted in ``capped``)."""
    deps, facts = parse_manifest(manifest, text)
    findings: list[Finding] = []
    per_rule: Counter[str] = Counter()
    seen: set[tuple[str, int]] = set()
    lines = text.split("\n")
    go = facts.get("go_version")
    if go is not None and (go[0], go[1]) < (1, 24):
        line = go[2]
        findings.append(
            _finding(
                "TOOLCHAIN-GO-PRE-124",
                "Go version below 1.24 (no crypto/mlkem, no default hybrid TLS)",
                Category.HYGIENE,
                Severity.INFO,
                Confidence.HIGH,
                None,
                f"This module targets Go {go[0]}.{go[1]}. Go 1.24 adds crypto/mlkem and turns on"
                " hybrid post-quantum key exchange (X25519MLKEM768) in crypto/tls by default. Raise"
                " the go directive to 1.24 or later.",
                ["code.go.curve_preferences"],
                None,
                rel_path,
                line,
                _snip(lines, line),
                context,
                target,
                {"go_version": f"{go[0]}.{go[1]}"},
                include_snippets,
                [],
            )
        )
    for dep in deps:
        pkg = _lookup(dep.ecosystem, dep.name)
        if pkg is None or (dep.name, dep.line) in seen:
            continue
        seen.add((dep.name, dep.line))
        evidence = {
            "package": dep.name,
            "version": dep.version.lstrip("=").strip(),
            "ecosystem": dep.ecosystem,
        }
        tags = ["dev-dependency"] if dep.dev else []
        alg = pkg.algorithms[0]
        rid = {"qv": "DEP-QV", "weak": "DEP-WEAK"}.get(pkg.signal, "DEP-PQ")
        signal_ok = _take(per_rule, capped, rid)
        if signal_ok and pkg.signal == "qv":
            findings.append(
                _finding(
                    "DEP-QV",
                    f"Dependency provides quantum-vulnerable algorithms: {dep.name}",
                    Category.QV_UNK,
                    Severity.LOW,
                    Confidence.MEDIUM,
                    alg,
                    f"This project depends on a library that {pkg.note}. Check how it is used"
                    " before the 2030 deadlines.",
                    pkg.remediation or ("code.kex_to_mlkem",),
                    dep,
                    rel_path,
                    dep.line,
                    dep.snippet,
                    context,
                    target,
                    evidence,
                    include_snippets,
                    tags,
                )
            )
        elif signal_ok and pkg.signal == "weak":
            findings.append(
                _finding(
                    "DEP-WEAK",
                    f"Dependency provides weak or broken algorithms: {dep.name}",
                    Category.WEAK,
                    Severity.LOW,
                    Confidence.MEDIUM,
                    alg,
                    f"This project depends on a library that {pkg.note}. Make sure it is not used"
                    " to protect data or verify identities.",
                    pkg.remediation or ("code.replace_weak_primitive",),
                    dep,
                    rel_path,
                    dep.line,
                    dep.snippet,
                    context,
                    target,
                    evidence,
                    include_snippets,
                    tags,
                )
            )
        elif signal_ok:
            findings.append(
                _finding(
                    "DEP-PQ",
                    f"Dependency provides post-quantum algorithms: {dep.name}",
                    Category.PQ,
                    Severity.INFO,
                    Confidence.MEDIUM,
                    alg,
                    f"This project depends on a library that {pkg.note}.",
                    pkg.remediation,
                    dep,
                    rel_path,
                    dep.line,
                    dep.snippet,
                    context,
                    target,
                    evidence,
                    include_snippets,
                    tags,
                )
            )
        if (
            dep.ecosystem == "pypi"
            and _normalize("pypi", dep.name) == "cryptography"
            and dep.version
            and caps_below(dep.version, 47)
            and _take(per_rule, capped, "DEP-PYCA-PRE-PQ")
        ):
            findings.append(
                _finding(
                    "DEP-PYCA-PRE-PQ",
                    "cryptography older than 47 (no ML-KEM / ML-DSA)",
                    Category.HYGIENE,
                    Severity.INFO,
                    Confidence.HIGH,
                    None,
                    "cryptography 47 and later include ML-KEM and ML-DSA. Upgrade before you start"
                    " post-quantum work.",
                    ["code.python.pyca_pq"],
                    dep,
                    rel_path,
                    dep.line,
                    dep.snippet,
                    context,
                    target,
                    {"package": dep.name, "version": dep.version.lstrip("=").strip()},
                    include_snippets,
                    tags,
                )
            )
    return findings
