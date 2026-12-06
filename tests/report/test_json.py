"""Report JSON (§7.5): serialization round trip and excluded options."""

from __future__ import annotations

import json

import pytest

from pqcheckup import constants
from pqcheckup.models import ScanOptions
from pqcheckup.report import render
from pqcheckup.report.json_report import render_json
from pqcheckup.serialization import load_report
from tests.conftest import golden_stems
from tests.risk.factories import combined_report, golden_report


@pytest.mark.parametrize("stem", golden_stems())
def test_round_trip(stem: str) -> None:
    report = golden_report(stem)
    assert load_report(render_json(report), strict=True) == report


def test_combined_round_trip_and_outline() -> None:
    report = combined_report(ScanOptions(ssh=True, shelf_life_years=5, ca_file="/etc/ca.pem"))
    text = render(report, "json")
    data = json.loads(text)
    assert list(data) == [
        "report_schema_version",
        "tool",
        "scan_id",
        "generated_at",
        "options",
        "summary",
        "endpoints",
        "code",
        "findings",
        "deadlines",
        "remediations",
        "methodology",
    ]
    assert data["report_schema_version"] == constants.REPORT_SCHEMA_VERSION
    assert data["tool"] == {
        "name": "pqcheckup",
        "version": constants.VERSION,
        "knowledge_reviewed": report.tool.knowledge_reviewed,
    }
    assert "ca_file" not in data["options"] and "user_agent" not in data["options"]
    assert "/etc/ca.pem" not in text
    assert data["methodology"]["rubric_version"] == "1"
    assert set(data["summary"]["counts"]) == {"critical", "high", "medium", "low", "info"}
    assert data["summary"]["domain_grades"]["google.com:443"]["grade"] == "B"
    assert load_report(text, strict=True) == report


def test_unknown_format_raises() -> None:
    with pytest.raises(ValueError, match="unknown format"):
        render(golden_report("endpoint_pq_default_sucuri"), "pdf")
