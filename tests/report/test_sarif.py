"""SARIF 2.1.0 (§7.8): required keys, relative URIs, startLine >= 1."""

from __future__ import annotations

import dataclasses
import json

from pqcheckup.models import Location
from pqcheckup.report import render
from pqcheckup.report.sarif import build_sarif, result_uri
from tests.risk.factories import code_result, combined_report, golden_report, report_for


def test_required_keys_and_results() -> None:
    report = combined_report()
    data = json.loads(render(report, "sarif"))
    assert data["version"] == "2.1.0"
    assert data["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    (run,) = data["runs"]
    driver = run["tool"]["driver"]
    assert (
        driver["name"] == "Post-Quantum Checkup"
        and driver["semanticVersion"] == report.tool.version
    )
    assert run["columnKind"] == "utf16CodeUnits"
    code_ids = {f.id for f in report.findings if f.context.value != "endpoint"}
    assert {r["partialFingerprints"]["pqcheckup/v1"] for r in run["results"]} == code_ids
    rule_ids = [r["id"] for r in driver["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    for result in run["results"]:
        assert result["ruleId"] == rule_ids[result["ruleIndex"]]
        assert result["level"] in {"error", "warning", "note"}
        assert result["message"]["text"]
        loc = result["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        assert loc["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert not uri.startswith("/") and "\\" not in uri and ":" not in uri
        assert loc["region"]["startLine"] >= 1
        assert set(result["properties"]) >= {"severity", "confidence", "context", "category"}
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"] and rule["fullDescription"]["text"]
        tags = rule["properties"]["tags"]
        assert tags[:3] == ["security", "cryptography", "post-quantum"]


def test_levels_and_security_severity() -> None:
    data = build_sarif(golden_report("code_result_mixed"))
    run = data["runs"][0]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert by_rule["KEY-PRIVATE-COMMITTED"]["level"] == "error"
    assert rules["KEY-PRIVATE-COMMITTED"]["properties"]["security-severity"] == "9.5"
    assert by_rule["CFG-NGINX-CURVE-NO-PQ"]["level"] == "error"
    assert rules["CFG-NGINX-CURVE-NO-PQ"]["properties"]["security-severity"] == "8.0"
    assert by_rule["PY-JWT-RS256"]["level"] == "warning"
    assert rules["PY-JWT-RS256"]["properties"]["security-severity"] == "5.5"
    assert by_rule["DEP-QV"]["level"] == "note"
    assert rules["DEP-QV"]["properties"]["security-severity"] == "2.0"
    assert "security-severity" not in rules["DEP-PYCA-PRE-PQ"]["properties"]
    assert rules["CFG-NGINX-CURVE-NO-PQ"]["help"]["text"].startswith("Turn on hybrid")


def test_missing_line_and_odd_paths() -> None:
    code = code_result()
    first = dataclasses.replace(code.findings[0], location=Location("./src\\app.py", None))
    second = dataclasses.replace(code.findings[1], location=Location("/abs/x.py", 0))
    code = dataclasses.replace(code, findings=[first, second])
    run = build_sarif(report_for([], code))["runs"][0]
    for result in run["results"]:
        loc = result["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] == 1
        assert not loc["artifactLocation"]["uri"].startswith(("/", "./"))
    assert result_uri("./a/b.py") == "a/b.py"
    assert result_uri("a\\b.py") == "a/b.py"


def test_endpoint_only_report_has_no_results() -> None:
    data = build_sarif(golden_report("endpoint_pq_default_legacy"))
    assert data["runs"][0]["results"] == []
