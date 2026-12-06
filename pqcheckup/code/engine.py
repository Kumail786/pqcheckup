"""Code scan pipeline (IMPLEMENTATION_PLAN.md §4, §6.1). Owner: workstream B.

For every file the source yields: classify (language, config, manifest, key file, context) →
skip prose / oversized / binary files → keys and certificates → configs → manifests → code rules
(keyword prefilter, comment stripping, regex match, ``extract``, ``when`` overrides,
``requires_any`` confidence downgrade, context severity cap, dedupe on (rule, path, line)).
The ``code_deadline_s`` budget is checked between files and inside the per-file loops (comment
stripping, rule matching, key parsing); when it runs out ``stats.truncated`` is set and the
partial result is returned. Findings are capped at ``MAX_FINDINGS_PER_RULE_PER_FILE`` per rule and
file and ``MAX_FINDINGS_PER_SCAN`` per scan; hitting a cap also sets ``stats.truncated`` and adds
a note to ``errors``.
"""

from __future__ import annotations

import bisect
import re
import time
from collections import Counter
from collections.abc import Mapping

from pqcheckup import constants
from pqcheckup.code import classify, configs, keys, manifests
from pqcheckup.code.limits import (
    MAX_FINDINGS_PER_RULE_PER_FILE,
    MAX_FINDINGS_PER_SCAN,
    DeadlineReached,
    check_deadline,
)
from pqcheckup.code.rules import CodeRule, ConfigRule, RuleSet, load_rules
from pqcheckup.code.sources import CodeSource, _excluded
from pqcheckup.code.strip import strip_comments
from pqcheckup.models import (
    Category,
    CodeScanResult,
    Confidence,
    Context,
    Finding,
    KeyMaterial,
    Location,
    ProgressFn,
    ScanOptions,
    Severity,
    make_finding_id,
)

__all__ = ["scan_code"]

MAX_TEXT_BYTES = 2 * 2**20
MAX_SKIPPED_ENTRIES = 200
MAX_NOTES = 20  # cap notes kept in CodeScanResult.errors
_CHECK_EVERY = 256  # matches between deadline checks
_PROGRESS_EVERY = 250
_GRADED_CONTEXTS = frozenset({Context.PROD, Context.CONFIG, Context.MANIFEST})
_SEVERITY_RANK = {s: i for i, s in enumerate(constants.SEVERITY_ORDER)}
_CONF_DOWN = {
    Confidence.HIGH: Confidence.MEDIUM,
    Confidence.MEDIUM: Confidence.LOW,
    Confidence.LOW: Confidence.LOW,
}
_NL = re.compile(r"\n")
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,40})\}")
# Long base64-like runs are redacted from snippets/evidence so key material can never leak.
_SECRETISH = re.compile(r"[A-Za-z0-9+/=_-]{40,4000}")
_MAX_EVIDENCE = 120


def _redact(text: str) -> str:
    def repl(m: re.Match[str]) -> str:
        s = m.group()
        if any(c.isdigit() for c in s) or "+" in s or "/" in s:
            return "[redacted]"
        return s

    out = _SECRETISH.sub(repl, text)
    if "-----BEGIN" in out:
        out = out.split("-----BEGIN", 1)[0] + "[redacted key block]"
    return out


def cap_severity(severity: Severity, category: Category, context: Context) -> Severity:
    """§6.1 step 6: outside PROD/CONFIG/MANIFEST, cap at LOW (SECRET: at MEDIUM)."""
    if context in _GRADED_CONTEXTS:
        return severity
    cap = Severity.MEDIUM if category == Category.SECRET else Severity.LOW
    return severity if _SEVERITY_RANK[severity.value] <= _SEVERITY_RANK[cap.value] else cap


class _Lines:
    """Lazy line lookup (offset → 1-based line, line → text) for one file."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._nl: list[int] | None = None

    @property
    def newlines(self) -> list[int]:
        if self._nl is None:
            self._nl = [m.start() for m in _NL.finditer(self.text)]
        return self._nl

    def line_of(self, offset: int) -> int:
        return bisect.bisect_left(self.newlines, offset) + 1

    def line_text(self, line: int) -> str:
        nl = self.newlines
        start = 0 if line == 1 else nl[line - 2] + 1
        end = nl[line - 1] if line - 1 < len(nl) else len(self.text)
        return self.text[start:end]


def _format(message: str, captures: Mapping[str, int | str]) -> str:
    def repl(m: re.Match[str]) -> str:
        value = captures.get(m.group(1))
        return "?" if value is None else str(value)[:_MAX_EVIDENCE]

    return _PLACEHOLDER.sub(repl, message)


def _evidence(
    rule: CodeRule, groups: Mapping[str, str], extracted: Mapping[str, int | str]
) -> dict[str, str]:
    sources = {e.source for e in rule.extracts if e.source}
    ev: dict[str, str] = {}
    for name, value in groups.items():
        if name in sources or value is None:
            continue
        ev[name] = _redact(" ".join(str(value).split()))[:_MAX_EVIDENCE]
    for name, value in extracted.items():
        ev[name] = _redact(" ".join(str(value).split()))[:_MAX_EVIDENCE]
    return {k: v for k, v in ev.items() if v}


def _match_code_rules(
    rules: tuple[CodeRule, ...],
    rel_path: str,
    stripped: str,
    lowered: str,
    context: Context,
    target: str,
    include_snippets: bool,
    deadline: float | None = None,
    capped: Counter[str] | None = None,
) -> list[Finding]:
    """Run code rules over stripped text. Stops a rule after ``MAX_FINDINGS_PER_RULE_PER_FILE``
    findings (counted in ``capped``) and raises ``DeadlineReached`` when the budget runs out."""
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    lines = _Lines(stripped)
    matches = 0
    for rule in rules:
        check_deadline(deadline)
        if not any(k in lowered for k in rule.keywords):
            continue
        has_evidence: bool | None = None
        kept = 0
        for pattern in rule.patterns:
            if kept >= MAX_FINDINGS_PER_RULE_PER_FILE:
                break
            for m in pattern.finditer(stripped):
                matches += 1
                if matches % _CHECK_EVERY == 0:
                    check_deadline(deadline)
                line = lines.line_of(m.start())
                if (rule.id, line) in seen:
                    continue
                if kept >= MAX_FINDINGS_PER_RULE_PER_FILE:
                    if capped is not None:
                        capped[rule.id] += 1
                    break
                kept += 1
                seen.add((rule.id, line))
                if has_evidence is None:
                    has_evidence = not rule.requires_any or any(
                        p.search(stripped) for p in rule.requires_any
                    )
                groups = {k: v for k, v in m.groupdict().items() if v is not None}
                extracted: dict[str, int | str] = {}
                for ex in rule.extracts:
                    if ex.name in extracted:
                        continue  # first extract that yields a value wins
                    value = ex.apply(m)
                    if value is not None:
                        extracted[ex.name] = value
                captures: dict[str, int | str] = {**groups, **extracted}
                category, severity, confidence = rule.category, rule.severity, rule.confidence
                algorithm, title, message = rule.algorithm, rule.title, rule.message
                remediation = rule.remediation
                for ov in rule.overrides:
                    if not ov.condition.holds(captures):
                        continue
                    category = ov.category or category
                    severity = ov.severity or severity
                    confidence = ov.confidence or confidence
                    algorithm = ov.algorithm or algorithm
                    title = ov.title or title
                    message = ov.message or message
                    remediation = ov.remediation if ov.remediation is not None else remediation
                if not has_evidence:
                    confidence = _CONF_DOWN[confidence]
                snippet = None
                if include_snippets:
                    snippet = _redact(lines.line_text(line).strip())[:200] or None
                findings.append(
                    Finding(
                        id=make_finding_id(rule.id, target, rel_path, line),
                        rule_id=rule.id,
                        title=_format(title, captures),
                        category=category,
                        severity=cap_severity(severity, category, context),
                        confidence=confidence,
                        context=context,
                        target=target,
                        location=Location(path=rel_path, line=line),
                        algorithm=algorithm,
                        message=_format(message, captures),
                        evidence=_evidence(rule, groups, extracted),
                        snippet=snippet,
                        remediation_ids=list(remediation),
                    )
                )
    return findings


def _config_findings(
    config_type: str,
    rel_path: str,
    text: str,
    rules: tuple[ConfigRule, ...],
    context: Context,
    target: str,
    include_snippets: bool,
    capped: Counter[str] | None = None,
) -> list[Finding]:
    directives = configs.parse_config(config_type, rel_path, text)
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    per_rule: Counter[str] = Counter()
    for hit in configs.evaluate(config_type, directives, rules):
        rule, d = hit.rule, hit.directive
        if (rule.id, d.line) in seen:
            continue
        seen.add((rule.id, d.line))
        per_rule[rule.id] += 1
        if per_rule[rule.id] > MAX_FINDINGS_PER_RULE_PER_FILE:
            if capped is not None:
                capped[rule.id] += 1
            continue
        evidence = {"directive": d.name, "value": hit.value}
        if hit.matched:
            evidence["matched"] = ",".join(hit.matched)
        if rule.check == "missing_in_block":
            evidence = {"block": " ".join(d.args), "missing": "/".join(rule.directives)}
        ev = {k: _redact(v)[:_MAX_EVIDENCE] for k, v in evidence.items() if v}
        out.append(
            Finding(
                id=make_finding_id(rule.id, target, rel_path, d.line),
                rule_id=rule.id,
                title=rule.title,
                category=rule.category,
                severity=cap_severity(rule.severity, rule.category, context),
                confidence=rule.confidence,
                context=context,
                target=target,
                location=Location(path=rel_path, line=d.line),
                algorithm=rule.algorithm,
                message=rule.message,
                evidence=ev,
                snippet=_redact(d.text)[:200] if include_snippets else None,
                remediation_ids=list(rule.remediation),
                tags=[f"config:{config_type}"],
            )
        )
    return out


def _decode(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.decode("utf-8", errors="replace")


def _cap_per_rule(findings: list[Finding], capped: Counter[str]) -> list[Finding]:
    """Keep at most ``MAX_FINDINGS_PER_RULE_PER_FILE`` findings per rule (one file's findings)."""
    per_rule: Counter[str] = Counter(f.rule_id for f in findings)
    if not per_rule or max(per_rule.values()) <= MAX_FINDINGS_PER_RULE_PER_FILE:
        return findings
    kept: Counter[str] = Counter()
    out: list[Finding] = []
    for f in findings:
        kept[f.rule_id] += 1
        if kept[f.rule_id] <= MAX_FINDINGS_PER_RULE_PER_FILE:
            out.append(f)
        else:
            capped[f.rule_id] += 1
    return out


class _FileScan:
    """Per-file output, merged into the result only when the file finished in time."""

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.materials: list[KeyMaterial] = []
        self.manifest: str | None = None
        self.language: str | None = None
        self.capped: Counter[str] = Counter()


def _scan_file(
    fs: _FileScan,
    rel: str,
    fc: classify.FileClass,
    data: bytes,
    ruleset: RuleSet,
    target: str,
    include_snippets: bool,
    deadline: float | None,
) -> bool:
    """Scan one file into ``fs``; True when it was scanned (not skipped for lack of keywords)."""
    path_ctx = classify.path_context(rel)
    if fc.key_candidate:
        ctx = classify.resolve_context(path_ctx)
        ks = keys.scan_key_file(
            rel, data, ext=fc.ext, context=ctx, target=target, deadline=deadline
        )
        fs.materials.extend(ks.materials)
        fs.findings.extend(ks.findings)
        fs.language = "key"
        return True

    text = _decode(data)
    content_ctx = classify.content_context(text)
    scanned = False
    if fc.manifest:
        ctx = classify.resolve_context(path_ctx, content_ctx, base=Context.MANIFEST)
        fs.manifest = rel
        fs.findings.extend(
            manifests.scan_manifest(
                rel,
                fc.manifest,
                text,
                context=ctx,
                target=target,
                include_snippets=include_snippets,
                capped=fs.capped,
            )
        )
        fs.language = "manifest"
        scanned = True
    elif fc.language:
        ctx = classify.resolve_context(path_ctx, content_ctx)
        lowered = text.lower()
        if any(k in lowered for k in ruleset.keywords(fc.language)):
            stripped = strip_comments(text, fc.language, deadline=deadline)
            fs.findings.extend(
                _match_code_rules(
                    ruleset.for_language(fc.language),
                    rel,
                    stripped,
                    stripped.lower(),
                    ctx,
                    target,
                    include_snippets,
                    deadline,
                    fs.capped,
                )
            )
            fs.language = fc.language
            scanned = True
    else:
        ctype = classify.config_type(rel, text)
        if ctype:
            ctx = classify.resolve_context(path_ctx, content_ctx, base=Context.CONFIG)
            fs.findings.extend(
                _config_findings(
                    ctype,
                    rel,
                    text,
                    ruleset.for_config(ctype),
                    ctx,
                    target,
                    include_snippets,
                    fs.capped,
                )
            )
            fs.language = "config"
            scanned = True
    check_deadline(deadline)

    # Embedded key material in any text file (PEM blocks; ssh public keys outside code).
    if (
        "-----BEGIN " in text
        or "PuTTY-User-Key-File-" in text
        or (not fc.language and " AAAA" in text)
    ):
        ctx = classify.resolve_context(path_ctx, content_ctx)
        ks = keys.scan_text_for_keys(
            rel,
            text,
            context=ctx,
            target=target,
            ssh_public_lines=not fc.language,
            deadline=deadline,
        )
        if ks.materials:
            fs.materials.extend(ks.materials)
            fs.findings.extend(ks.findings)
            scanned = True
    return scanned


def scan_code(
    source: CodeSource, options: ScanOptions, progress: ProgressFn | None = None
) -> CodeScanResult:
    """Classify, prefilter, strip comments, match rules, keys and manifests; return findings."""
    t0 = time.monotonic()
    ruleset: RuleSet = load_rules()
    target = source.label
    result = CodeScanResult(root_label=target)
    stats = result.stats
    skipped: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    deadline = None if options.code_deadline_s is None else t0 + options.code_deadline_s
    include_snippets = options.include_snippets
    say = progress or (lambda _msg: None)
    say(f"code: scanning {target}")
    notes = 0

    def note(message: str) -> None:
        nonlocal notes
        notes += 1
        if notes <= MAX_NOTES:
            result.errors.append(message)
        elif notes == MAX_NOTES + 1:
            result.errors.append("more findings caps were hit; further notes omitted")

    for sf in source.iter_files():
        if deadline is not None and time.monotonic() > deadline:
            stats.truncated = True
            result.errors.append("code scan stopped early: time budget reached")
            break
        stats.files_seen += 1
        if stats.files_seen % _PROGRESS_EVERY == 0:
            say(f"code: {stats.files_seen} files seen")
        rel = sf.rel_path
        if options.code_exclude and _excluded(rel, options.code_exclude):
            skipped["excluded"] += 1
            continue
        fc = classify.classify_path(rel)
        if fc.prose:
            skipped["prose"] += 1
            continue
        if sf.size > MAX_TEXT_BYTES and not fc.key_candidate:
            skipped["too_large"] += 1
            continue
        data = sf.read()
        if not fc.key_candidate and b"\x00" in data[:8192]:
            skipped["binary"] += 1
            continue

        fs = _FileScan()
        try:
            scanned = _scan_file(fs, rel, fc, data, ruleset, target, include_snippets, deadline)
        except DeadlineReached:
            stats.truncated = True
            result.errors.append(f"code scan stopped early: time budget reached in {rel[:200]}")
            break
        if fs.manifest:
            result.manifests.append(fs.manifest)
        if not scanned:
            skipped["no_keyword" if fc.language else "unsupported"] += 1
            continue
        stats.files_scanned += 1
        stats.bytes_scanned += len(data)
        if fs.language:
            languages[fs.language] += 1
        found = _cap_per_rule(fs.findings, fs.capped)
        for rule_id in sorted(fs.capped):
            stats.truncated = True
            note(
                f"findings capped: {rule_id} matched more than"
                f" {MAX_FINDINGS_PER_RULE_PER_FILE} times in {rel[:200]}; the first"
                f" {MAX_FINDINGS_PER_RULE_PER_FILE} are reported"
            )
        result.key_material.extend(fs.materials)
        room = MAX_FINDINGS_PER_SCAN - len(result.findings)
        if len(found) > room:
            result.findings.extend(found[:room])
            stats.truncated = True
            result.errors.append(
                f"code scan stopped early: more than {MAX_FINDINGS_PER_SCAN} findings"
                f" (stopped in {rel[:200]})"
            )
            break
        result.findings.extend(found)

    for entry in source.skipped:
        reason = entry.rsplit(": ", 1)[-1] if ": " in entry else "skipped"
        skipped[reason.replace(" ", "_")] += 1
    result.skipped_entries = list(source.skipped[:MAX_SKIPPED_ENTRIES])
    stats.files_skipped = dict(sorted(skipped.items()))
    stats.languages = dict(sorted(languages.items()))
    result.findings = _dedupe(result.findings)
    stats.duration_ms = int((time.monotonic() - t0) * 1000)
    say(f"code: done, {len(result.findings)} findings in {stats.files_scanned} files")
    return result


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Dedupe on (rule_id, path, line), keeping first occurrence and a stable order."""
    seen: set[tuple[str, str, int | None]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (
            f.rule_id,
            f.location.path if f.location else "",
            f.location.line if f.location else None,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    out.sort(
        key=lambda f: (
            f.location.path if f.location else "",
            (f.location.line or 0) if f.location else 0,
            f.rule_id,
        )
    )
    return out
