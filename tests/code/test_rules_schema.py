"""Rule files: schema, ReDoS lint, ids, counts and docs sync (IMPLEMENTATION_PLAN.md §6.2, §9)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from pqcheckup import constants
from pqcheckup.code import ruledoc
from pqcheckup.code.classify import LANGUAGES
from pqcheckup.code.rules import (
    BUILTIN_RULES,
    known_rule_ids,
    lint_regex,
    load_rules,
    parse_condition,
)
from pqcheckup.errors import RuleError

MIN_COUNTS = {
    "python": 14,
    "javascript": 12,
    "java": 12,
    "go": 10,
    "c": 10,
    "csharp": 8,
    "php": 7,
    "rust": 7,
    "ruby": 6,
    "swift": 6,
}
MIN_CONFIG = 22
PREFIX = {
    "python": "PY-",
    "javascript": "JS-",
    "java": "JV-",
    "go": "GO-",
    "c": "C-",
    "csharp": "CS-",
    "php": "PHP-",
    "rust": "RS-",
    "ruby": "RB-",
    "swift": "SW-",
}
GOLDEN = Path(__file__).resolve().parents[1] / "data" / "golden" / "code_result_mixed.json"
REQUIRED_CONFIG_IDS = {
    "CFG-SSH-KEX-NO-PQ",
    "CFG-SSH-KEX-CLASSICAL-FIRST",
    "CFG-SSH-DSS",
    "CFG-SSH-RSA-SHA1",
    "CFG-SSH-WEAK-KEX",
    "CFG-NGINX-CURVE-NO-PQ",
    "CFG-NGINX-GROUPS-NO-PQ",
    "CFG-NGINX-LEGACY-PROTOCOL",
    "CFG-APACHE-GROUPS-NO-PQ",
    "CFG-HAPROXY-CURVES-NO-PQ",
    "CFG-OPENSSL-GROUPS-NO-PQ",
    "CFG-OPENSSL-MINPROTOCOL",
    "CFG-OPENSSL-REQ-WEAK",
    "CFG-TF-ALB-DEFAULT-POLICY",
    "CFG-TF-ALB-NO-PQ",
    "CFG-TF-APIGW-NO-PQ",
    "CFG-TF-TLS-KEY-RSA-SMALL",
}


def _all_patterns() -> list[tuple[str, str]]:
    rs = load_rules()
    out: list[tuple[str, str]] = []
    for r in rs.code:
        out += [(r.id, p.pattern) for p in (*r.patterns, *r.requires_any)]
        for ex in r.extracts:
            out += [(r.id, p.pattern) for p in ex.patterns]
        out += [(r.id, ov.condition.regex.pattern) for ov in r.overrides if ov.condition.regex]
    for c in rs.config:
        out += [(c.id, p.pattern) for p in c.patterns]
        out += [(c.id, p.pattern) for _, p in c.block_match]
        if c.split is not None:
            out.append((c.id, c.split.pattern))
    return out


# ----------------------------------------------------------------------------------- the rules
@pytest.mark.parametrize("lang", LANGUAGES)
def test_minimum_rule_counts(lang: str) -> None:
    assert len(load_rules().for_language(lang)) >= MIN_COUNTS[lang]


def test_config_rule_count_and_required_ids() -> None:
    rs = load_rules()
    assert len(rs.config) >= MIN_CONFIG
    assert {c.id for c in rs.config} >= REQUIRED_CONFIG_IDS


def test_ids_are_unique_and_prefixed() -> None:
    rs = load_rules()
    ids = rs.ids()
    assert len(ids) == len(set(ids))
    assert not set(ids) & set(BUILTIN_RULES)
    for r in rs.code:
        assert re.fullmatch(r"[A-Z0-9-]{3,60}", r.id)
        assert all(r.id.startswith(PREFIX[lang]) for lang in r.languages), r.id
    assert all(c.id.startswith("CFG-") for c in rs.config)


def test_golden_rule_ids_are_known() -> None:
    golden = json.loads(GOLDEN.read_text())
    assert {f["rule_id"] for f in golden["findings"]} <= known_rule_ids()


def test_algorithms_and_remediation_ids_are_valid() -> None:
    rs = load_rules()
    for r in rs.code:
        algs = [r.algorithm] + [ov.algorithm for ov in r.overrides if ov.algorithm]
        rems = list(r.remediation)
        for ov in r.overrides:
            rems += list(ov.remediation or ())
        assert set(algs) <= set(constants.ALGORITHM_IDS), r.id
        assert set(rems) <= set(constants.REMEDIATION_IDS), r.id
    for c in rs.config:
        assert c.algorithm in constants.ALGORITHM_IDS, c.id
        assert set(c.remediation) <= set(constants.REMEDIATION_IDS), c.id


def test_rule_text_is_present_and_keywords_are_lowercase() -> None:
    rs = load_rules()
    for r in rs.code:
        assert r.title and r.message and r.patterns and r.keywords, r.id
        assert all(k == k.lower() and k.strip() for k in r.keywords), r.id
        assert all(ref.startswith("https://") for ref in r.references), r.id
    for c in rs.config:
        assert c.title and c.message and c.directives, c.id


def test_pq_rules_are_info_or_prestandard_low() -> None:
    for r in load_rules().code:
        if r.category.value == "PQ":
            assert r.severity.value in ("info", "low"), r.id


@pytest.mark.parametrize(("rule_id", "pattern"), _all_patterns())
def test_every_shipped_pattern_passes_redos_lint(rule_id: str, pattern: str) -> None:
    assert lint_regex(pattern) == [], rule_id


# ----------------------------------------------------------------------------------- the lint
@pytest.mark.parametrize(
    "pattern",
    [
        r"(a+)+$",
        r"(.*)*",
        r"\w+\s",
        r".*foo",
        r"[^)]*\)",
        r"(\w{1,5}\s?){1,200}",
        r"x{0,9000}",
        r"(a)\1",
        r"(",
        "a" * 2001,
    ],
)
def test_lint_rejects_dangerous_patterns(pattern: str) -> None:
    assert lint_regex(pattern)


@pytest.mark.parametrize(
    "pattern",
    [r"\brsa\.generate\s{0,5}\(", r"[^)]{0,300}", r"(?:\n[^\n]{0,300}){0,6}", r"(?i)md5|sha1"],
)
def test_lint_accepts_bounded_patterns(pattern: str) -> None:
    assert lint_regex(pattern) == []


# ----------------------------------------------------------------------------------- conditions
@pytest.mark.parametrize(
    ("text", "captures", "holds"),
    [
        ("key_size < 2048", {"key_size": 1024}, True),
        ("key_size < 2048", {"key_size": "4096"}, False),
        ("key_size < 2048", {}, False),
        ("key_size >= 2048", {"key_size": "abc"}, False),
        ("alg in ['MD5', 'sha1']", {"alg": "SHA1"}, True),
        ("alg in ['MD5']", {"alg": "md4"}, False),
        ("groups matches '(?i)mlkem'", {"groups": "X25519MLKEM768:X25519"}, True),
    ],
)
def test_condition_grammar(text: str, captures: dict[str, int | str], holds: bool) -> None:
    assert parse_condition(text).holds(captures) is holds


@pytest.mark.parametrize(
    "text",
    [
        "__import__('os').system('id')",
        "key_size < 2048 or True",
        "len(x) > 1",
        "alg matches '(a+)+$'",
        "",
    ],
)
def test_condition_grammar_rejects_code(text: str) -> None:
    with pytest.raises(RuleError):
        parse_condition(text)


# ----------------------------------------------------------------------------------- validation
GOOD = """
[[rule]]
id = "PY-TEST-RULE"
title = "Test"
languages = ["python"]
category = "QV-UNK"
severity = "medium"
confidence = "high"
algorithm = "RSA"
keywords = ["thing"]
patterns = ['\\bthing\\((?P<n>\\d{1,5})\\)']
message = "Found {n}."
remediation = ["code.kex_to_mlkem"]
"""


def _write(tmp_path: Path, body: str, name: str = "code/python.toml") -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("schema_version = 1\n" + body)
    return tmp_path


def test_custom_rules_dir_loads(tmp_path: Path) -> None:
    rs = load_rules(_write(tmp_path, GOOD))
    assert [r.id for r in rs.code] == ["PY-TEST-RULE"]


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ('algorithm = "RSA"', 'algorithm = "RSA-9000"', "algorithm"),
        ('["code.kex_to_mlkem"]', '["code.made_up"]', "remediation"),
        (r"\d{1,5}", r"\d+", "unbounded"),
        ('message = "Found {n}."', 'message = "Found {size}."', "size"),
        ('keywords = ["thing"]', 'keywords = ["Thing"]', "lower-case"),
        ('severity = "medium"', 'severity = "urgent"', "severity"),
        ('id = "PY-TEST-RULE"', 'id = "py test"', "id"),
        ('title = "Test"', 'title = "Test"\nbogus = 1', "unknown keys"),
        ('title = "Test"', 'title = "Test"\nreferences = ["http://x.example"]', "https"),
        ('id = "PY-TEST-RULE"', 'id = "KEY-WEAK"', "reserved"),
    ],
)
def test_invalid_rules_raise(tmp_path: Path, old: str, new: str, error: str) -> None:
    assert old in GOOD
    with pytest.raises(RuleError, match=error):
        load_rules(_write(tmp_path, GOOD.replace(old, new)))


def test_duplicate_ids_raise(tmp_path: Path) -> None:
    with pytest.raises(RuleError, match="duplicate"):
        load_rules(_write(tmp_path, GOOD + GOOD))


def test_when_condition_must_use_a_capture(tmp_path: Path) -> None:
    body = GOOD + '[[rule.when]]\ncondition = "missing < 5"\nseverity = "high"\n'
    with pytest.raises(RuleError, match="missing"):
        load_rules(_write(tmp_path, body))


def test_config_rule_needs_check_inputs(tmp_path: Path) -> None:
    body = """
[[rule]]
id = "CFG-TEST"
kind = "config"
config_types = ["nginx"]
title = "t"
category = "WEAK"
severity = "low"
confidence = "high"
algorithm = "TLS1.0"
directive = "ssl_protocols"
check = "list_contains_any"
message = "m"
remediation = []
"""
    with pytest.raises(RuleError, match="tokens and split"):
        load_rules(_write(tmp_path, body, "config/nginx.toml"))


# ----------------------------------------------------------------------------------- docs
def test_docs_rule_table_is_in_sync() -> None:
    current = ruledoc.DOC_PATH.read_text(encoding="utf-8")
    assert current == ruledoc.update_doc(current, ruledoc.render_table()), (
        "docs/rules.md is stale: run python -m pqcheckup.code.ruledoc --write"
    )


def test_docs_list_every_rule() -> None:
    text = ruledoc.DOC_PATH.read_text(encoding="utf-8")
    for rid in known_rule_ids():
        assert f"`{rid}`" in text, rid
