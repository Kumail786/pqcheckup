"""Knowledge files: completeness, verification rules and validator failures (§7.1)."""

from __future__ import annotations

import copy
import re
from datetime import date
from typing import Any

import pytest

from pqcheckup import constants
from pqcheckup.errors import KnowledgeError
from pqcheckup.knowledge import (
    build_knowledge,
    load_knowledge,
    parse_algorithms,
    parse_compliance,
    parse_remediations,
    read_toml,
    version_lt,
)
from pqcheckup.risk.endpoint_findings import ENDPOINT_RULE_IDS

KB = load_knowledge()
RULE_ID = re.compile(r"^[A-Z0-9][A-Z0-9-]*$")
# Config rule ids required by IMPLEMENTATION_PLAN.md §6.3 (plus the §6.2 example).
PLAN_CONFIG_RULE_IDS = frozenset(
    {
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
)


def _raw(name: str) -> dict[str, Any]:
    return copy.deepcopy(read_toml(name))


def _rem_entry(data: dict[str, Any], rem_id: str) -> dict[str, Any]:
    return next(e for e in data["remediation"] if e["id"] == rem_id)


# --------------------------------------------------------------------------- loading
def test_load_is_cached() -> None:
    assert load_knowledge() is load_knowledge()


def test_every_algorithm_and_remediation_id_is_defined() -> None:
    assert set(KB.algorithms) == set(constants.ALGORITHM_IDS)
    assert list(KB.remediations) == list(constants.REMEDIATION_IDS)


def test_reviewed_date_is_oldest_and_iso() -> None:
    assert date.fromisoformat(KB.reviewed) <= min(r.reviewed for r in KB.remediations.values())


def test_tls_groups_map_to_algorithms() -> None:
    assert KB.algorithm_for_group(0x11EC).id == "X25519MLKEM768"
    assert KB.algorithm_for_group(0x001D).id == "X25519"
    assert KB.algorithm_for_group(0x0017).id == "ECDH"
    assert KB.algorithm_for_group(0x6399).id == "Kyber-prestandard"
    for code, (_, kind) in constants.TLS_GROUPS.items():
        if kind != "pq_draft":
            assert KB.algorithm_for_group(code) is not None, hex(code)
    assert KB.algorithm_for_group(0xFFFF) is None


def test_hybrid_and_quantum_levels() -> None:
    hybrid = KB.algorithms["X25519MLKEM768"]
    assert hybrid.cbom["nist_q_level"] == 3
    assert list(hybrid.cbom["hybrid"]) == ["ML-KEM-768", "X25519"]
    assert KB.algorithms["X25519"].cbom["nist_q_level"] == 0
    assert KB.algorithms["RSA"].quantum == "broken"
    assert KB.algorithms["AES-256"].category == "SYM"


# --------------------------------------------------------------------------- remediation rules
def test_verification_levels_and_sources() -> None:
    for rem in KB.remediations.values():
        assert rem.verification in {"V", "S"}, rem.id
        assert rem.steps, rem.id
        assert isinstance(rem.reviewed, date)
        if rem.verification == "V":
            assert any(s["url"].startswith("https://") for s in rem.sources), rem.id
        for s in rem.sources:
            assert s["url"] == "" or s["url"].startswith("https://"), rem.id
        if rem.config is not None:
            assert rem.config_verification in {"V", "S"}, rem.id
            if rem.verification == "S":
                assert rem.config_verification == "S", rem.id


def test_known_verified_entries() -> None:
    for rem_id in (
        "openssl.upgrade_35",
        "nginx.hybrid",
        "iis.hybrid",
        "aws.elb_pq_policy",
        "macos.ssh_client_pq_first",
        "cert.no_public_pq_yet",
    ):
        assert KB.remediations[rem_id].verification == "V", rem_id
    assert KB.remediations["apache.hybrid"].verification == "S"
    assert KB.remediations["apache.hybrid"].config_verification == "S"


def test_macos_entry_is_observed_fix() -> None:
    rem = KB.remediations["macos.ssh_client_pq_first"]
    assert rem.config is not None
    assert "KexAlgorithms ^mlkem768x25519-sha256" in rem.config
    assert any("Direct observation" in s["title"] for s in rem.sources)


def test_certificate_entry_says_nothing_to_change_today() -> None:
    assert "Nothing to change today" in KB.remediations["cert.no_public_pq_yet"].steps[0]


def test_platforms_and_applies_to_are_valid() -> None:
    platforms = set(constants.PLATFORM_KEYS) | {"*"}
    for rem in KB.remediations.values():
        assert set(rem.platforms) <= platforms, rem.id
        for rule in rem.applies_to:
            assert RULE_ID.match(rule), (rem.id, rule)
            if rule.startswith(("TLS-", "CERT-", "SSH-")) and not rule.startswith("CERT-FILE-"):
                assert rule in ENDPOINT_RULE_IDS, (rem.id, rule)
            elif rule.startswith("CFG-"):
                assert rule in PLAN_CONFIG_RULE_IDS, (rem.id, rule)


def test_every_actionable_endpoint_rule_has_a_remediation() -> None:
    no_advice = {
        "TLS-PQ-OK",
        "CERT-PQ",
        "SSH-PQ-OK",
        "TLS-INCONCLUSIVE",
        "TLS-UNREACHABLE",
        "SSH-UNREACHABLE",
        "SSH-HOSTKEY-QV",
        "TLS-H3-ADVERTISED",
        "TLS-H3-PQ-ONLY",  # informational: the TCP finding carries the fix
        "TLS-H3-CLASSICAL",
    }
    covered = {rule for rem in KB.remediations.values() for rule in rem.applies_to}
    for rule in ENDPOINT_RULE_IDS:
        if rule not in no_advice:
            assert rule in covered, rule


def test_code_rules_reference_known_remediations() -> None:
    rules_mod = pytest.importorskip("pqcheckup.code.rules")
    try:
        ruleset = rules_mod.load_rules()
    except Exception as exc:  # workstream B still in progress
        pytest.skip(f"code rules not loadable yet: {exc}")
    refs: set[str] = set()
    for rule in [*getattr(ruleset, "code", ()), *getattr(ruleset, "config", ())]:
        refs.update(getattr(rule, "remediation_ids", ()) or getattr(rule, "remediation", ()))
    assert refs <= set(constants.REMEDIATION_IDS)


def test_version_lt() -> None:
    assert version_lt("3.0.13", "3.5.0")
    assert not version_lt("3.5.0", "3.5.0")
    assert not version_lt("3.6", "3.5.0")
    assert version_lt("3.0.2-0ubuntu1.10", "3.5")


# --------------------------------------------------------------------------- validator failures
def test_unverified_entry_never_ships() -> None:
    data = _raw("remediation.toml")
    _rem_entry(data, "apache.hybrid")["verification"] = "U"
    with pytest.raises(KnowledgeError, match="never ship"):
        parse_remediations(data)


def test_missing_remediation_id_fails() -> None:
    data = _raw("remediation.toml")
    data["remediation"] = [e for e in data["remediation"] if e["id"] != "nginx.hybrid"]
    with pytest.raises(KnowledgeError, match=r"nginx\.hybrid"):
        parse_remediations(data)


def test_unknown_remediation_id_fails() -> None:
    data = _raw("remediation.toml")
    extra = copy.deepcopy(_rem_entry(data, "nginx.hybrid"))
    extra["id"] = "nginx.made_up"
    data["remediation"].append(extra)
    with pytest.raises(KnowledgeError):
        parse_remediations(data)


def test_verified_entry_needs_https_source() -> None:
    data = _raw("remediation.toml")
    _rem_entry(data, "nginx.hybrid")["sources"] = [{"title": "x", "url": "http://example.com"}]
    with pytest.raises(KnowledgeError):
        parse_remediations(data)


def test_suggested_entry_cannot_carry_verified_snippet() -> None:
    data = _raw("remediation.toml")
    _rem_entry(data, "apache.hybrid")["config_verification"] = "V"
    with pytest.raises(KnowledgeError):
        parse_remediations(data)


def test_unknown_platform_fails() -> None:
    data = _raw("remediation.toml")
    _rem_entry(data, "nginx.hybrid")["platforms"] = ["lighttpd"]
    with pytest.raises(KnowledgeError):
        parse_remediations(data)


def test_missing_reviewed_date_fails() -> None:
    data = _raw("remediation.toml")
    del _rem_entry(data, "nginx.hybrid")["reviewed"]
    with pytest.raises(KnowledgeError):
        parse_remediations(data)


def test_missing_algorithm_fails() -> None:
    data = _raw("algorithms.toml")
    data["algorithm"] = [a for a in data["algorithm"] if a["id"] != "RSA"]
    with pytest.raises(KnowledgeError):
        parse_algorithms(data)


def test_bad_quantum_status_fails() -> None:
    data = _raw("algorithms.toml")
    data["algorithm"][0]["quantum"] = "fine"
    with pytest.raises(KnowledgeError):
        parse_algorithms(data)


def test_deadline_validation() -> None:
    data = _raw("compliance.toml")
    data["deadline"][0]["verification"] = "rumour"
    with pytest.raises(KnowledgeError):
        parse_compliance(data)
    data = _raw("compliance.toml")
    data["deadline"][0]["framework"] = "mars"
    with pytest.raises(KnowledgeError):
        parse_compliance(data)


def test_build_knowledge_accepts_the_shipped_files() -> None:
    kb = build_knowledge(_raw("algorithms.toml"), _raw("compliance.toml"), _raw("remediation.toml"))
    assert kb.reviewed == KB.reviewed


# --------------------------------------------------------------------------- deadlines
def test_deadlines_cover_frameworks_and_label_secondary() -> None:
    assert {d.framework for d in KB.deadlines} == set(constants.FRAMEWORKS)
    for d in KB.deadlines:
        assert d.sources and all(s["url"].startswith("https://") for s in d.sources), d.id
        assert d.label == ("reported" if d.verification == "secondary" else ""), d.id
    sama = KB.deadline("sama-inventory")
    assert sama.date == date(2026, 12, 31)
    assert sama.label == "reported"
    assert KB.deadline("us-tls13").date == date(2030, 1, 2)
    assert [d.date for d in KB.deadlines] == sorted(d.date for d in KB.deadlines)
