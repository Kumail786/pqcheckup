"""SARIF 2.1.0 (IMPLEMENTATION_PLAN.md §7.8). Owner: workstream C.

Code findings only: endpoint findings have no file location. URIs are POSIX paths relative to
``%SRCROOT%``; ``startLine`` is always at least 1.
"""

from __future__ import annotations

import json
from typing import Any

from pqcheckup import constants
from pqcheckup.models import Context, Finding, Report, Severity

__all__ = ["SARIF_SCHEMA", "build_sarif", "render_sarif", "result_uri"]

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
}
LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def result_uri(path: str) -> str:
    """A relative POSIX URI: backslashes become slashes; leading "/" and "./" are dropped."""
    uri = path.replace("\\", "/")
    while uri.startswith(("./", "/")):
        uri = uri[2:] if uri.startswith("./") else uri[1:]
    return uri


def _rule(f: Finding, help_text: str) -> dict[str, Any]:
    props: dict[str, Any] = {
        "tags": ["security", "cryptography", "post-quantum", f.category.value],
        "precision": f.confidence.value,
    }
    if f.severity in SECURITY_SEVERITY:
        props["security-severity"] = SECURITY_SEVERITY[f.severity]
    rule: dict[str, Any] = {
        "id": f.rule_id,
        "name": f.rule_id,
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": f.message},
        "properties": props,
    }
    if help_text:
        rule["help"] = {"text": help_text}
    return rule


def build_sarif(report: Report) -> dict[str, Any]:
    findings = [
        f
        for f in report.findings
        if f.context != Context.ENDPOINT and f.location is not None and f.location.path
    ]
    titles = {r.id: r.title for r in report.remediations}
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        if f.rule_id not in index:
            help_text = "; ".join(titles[r] for r in f.remediation_ids if r in titles)
            index[f.rule_id] = len(rules)
            rules.append(_rule(f, help_text))
        loc = f.location
        assert loc is not None  # noqa: S101 - filtered above
        region: dict[str, Any] = {"startLine": max(1, loc.line or 1)}
        if loc.column:
            region["startColumn"] = max(1, loc.column)
        if loc.end_line and loc.end_line >= region["startLine"]:
            region["endLine"] = loc.end_line
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": index[f.rule_id],
                "level": LEVELS[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": result_uri(loc.path),
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": region,
                        }
                    }
                ],
                "partialFingerprints": {"pqcheckup/v1": f.id},
                "properties": {
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "context": f.context.value,
                    "category": f.category.value,
                    "algorithm": f.algorithm or "",
                    "risk_score": f.risk_score,
                },
            }
        )
    driver: dict[str, Any] = {
        "name": "Post-Quantum Checkup",
        "semanticVersion": report.tool.version,
        "rules": rules,
    }
    if constants.PROJECT_URL:
        driver["informationUri"] = constants.PROJECT_URL
    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA,
        "runs": [{"tool": {"driver": driver}, "results": results, "columnKind": "utf16CodeUnits"}],
    }


def render_sarif(report: Report) -> str:
    return json.dumps(build_sarif(report), indent=2, ensure_ascii=False)
