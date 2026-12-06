"""The HTTP/3 result on every report surface: HTML, JSON, CBOM, SARIF, Markdown, CLI and web."""

from __future__ import annotations

import io
import json

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqcheckup import cli, serialization
from pqcheckup.models import Report
from pqcheckup.report import render
from tests.risk.factories import endpoint, report_for
from tests.risk.test_http3_note import _with, h3_classical, h3_pq, h3_unreachable

VALIDATOR = JsonStrictValidator(SchemaVersion.V1_6)


def _tcp_no_tls13_h3_pq() -> Report:
    """No TLS 1.3 over TCP, X25519MLKEM768 over HTTP/3 (a live www host, 6 Dec 2026)."""
    return report_for([_with("endpoint_no_tls13_nginx_ubuntu", h3_pq())])


def test_grade_stays_tcp_based() -> None:
    plain = report_for([endpoint("endpoint_no_tls13_nginx_ubuntu")])
    report = _tcp_no_tls13_h3_pq()
    assert report.summary.overall_grade == plain.summary.overall_grade
    assert report.summary.overall_grade.value == "F"
    rules = {f.rule_id for f in report.findings}
    assert {"TLS-NO-TLS13", "TLS-H3-PQ-ONLY"} <= rules
    assert "TLS-H3-ADVERTISED" not in rules
    # The fix for the regular connection is still the top action.
    assert report.summary.top_actions[0].remediation_id == "tls.enable_tls13"


def test_html_endpoint_section_shows_http3() -> None:
    html = render(_tcp_no_tls13_h3_pq(), "html")
    assert "<h4>HTTP/3 (QUIC)</h4>" in html
    assert "Browsers using HTTP/3 (UDP port 443) get X25519MLKEM768" in html
    assert "<code>h3:preference</code>" in html  # raw probe log
    assert "Only HTTP/3 gets post-quantum key exchange" in html  # findings table
    failed = render(report_for([_with("endpoint_no_tls13_nginx_ubuntu", h3_unreachable())]), "html")
    assert "We could not test HTTP/3 on UDP port 443" in failed
    assert "HTTP/3: no QUIC answer within 3.0 s" in failed  # technical reason in the raw log
    none = render(report_for([endpoint("endpoint_no_tls13_nginx_ubuntu")]), "html")
    assert "HTTP/3 (QUIC)" not in none


def test_json_round_trip_keeps_http3() -> None:
    report = _tcp_no_tls13_h3_pq()
    data = json.loads(render(report, "json"))
    h3 = data["endpoints"][0]["http3"]
    assert h3["tested"] is True and h3["kex_status"] == "pq_default"
    assert h3["preferred_group"] == 0x11EC and h3["pq_groups"] == [0x11EC]
    assert data["options"]["http3_probe"] is True
    back = serialization.load_report(serialization.dumps(report), strict=True)
    assert back.endpoints[0].http3 == report.endpoints[0].http3


def test_old_reports_without_http3_still_load() -> None:
    data = json.loads(serialization.dumps(report_for([endpoint("endpoint_pq_default_legacy")])))
    del data["endpoints"][0]["http3"]
    del data["options"]["http3_probe"]
    back = serialization.load_report(data)
    assert back.endpoints[0].http3 is None and back.options.http3_probe is True


@pytest.mark.parametrize("h3", [h3_pq(), h3_classical(), h3_unreachable()], ids=str)
def test_cbom_is_valid_and_has_a_quic_protocol(h3: object) -> None:
    report = report_for([_with("endpoint_no_tls13_nginx_ubuntu", h3)])  # type: ignore[arg-type]
    text = render(report, "cbom")
    assert VALIDATOR.validate_str(text) is None
    data = json.loads(text)
    quic = [c for c in data["components"] if c["name"] == "TLS 1.3 over QUIC (HTTP/3)"]
    if not report.endpoints[0].http3.tested:  # type: ignore[union-attr]
        assert quic == []
        return
    (component,) = quic
    props = {p["name"]: p["value"] for p in component["properties"]}
    assert props["pqcheckup:transport"] == "quic" and props["pqcheckup:http3:udp_port"] == "443"
    proto = component["cryptoProperties"]["protocolProperties"]
    assert proto["type"] == "tls" and proto["version"] == "1.3"
    names = {c["bom-ref"]: c["name"] for c in data["components"]}
    group_names = {names[ref] for ref in proto["cryptoRefArray"]}
    tested = report.endpoints[0].http3
    assert tested is not None and tested.preferred_group_name is not None
    assert tested.preferred_group_name in group_names
    assert props["pqcheckup:http3:kex_status"] == tested.kex_status.value  # type: ignore[union-attr]
    target = next(d for d in data["dependencies"] if d["ref"].startswith("target:"))
    assert component["bom-ref"] in target["dependsOn"]


def test_cbom_quic_groups() -> None:
    data = json.loads(render(_tcp_no_tls13_h3_pq(), "cbom"))
    names = {c["bom-ref"]: c["name"] for c in data["components"]}
    (quic,) = [c for c in data["components"] if c["name"] == "TLS 1.3 over QUIC (HTTP/3)"]
    refs = quic["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]
    assert [names[r] for r in refs] == ["X25519MLKEM768"]


def test_sarif_and_markdown() -> None:
    report = _tcp_no_tls13_h3_pq()
    # SARIF holds code findings only (IMPLEMENTATION_PLAN §7.8): endpoint notes never go there.
    sarif = json.loads(render(report, "sarif"))
    assert sarif["runs"][0]["results"] == [] and sarif["runs"][0]["tool"]["driver"]["rules"] == []
    md = render(report, "md")
    assert "Browsers using HTTP/3 already get post-quantum key exchange." in md


def test_cli_summary_shows_http3_line() -> None:
    report = report_for(
        [
            _with("endpoint_no_tls13_nginx_ubuntu", h3_pq()),
            endpoint("endpoint_pq_default_legacy"),
        ]
    )
    out = io.StringIO()
    cli.print_summary(report, {}, out)
    lines = out.getvalue().splitlines()
    ep = report.endpoints[0]
    row = next(i for i, line in enumerate(lines) if line.startswith(f"  {ep.host}:{ep.port}"))
    assert lines[row + 1].strip() == "HTTP/3: post-quantum (X25519MLKEM768)"
    assert "Browsers using HTTP/3 already get post-quantum key exchange." in lines[row]
    assert sum("HTTP/3:" in line for line in lines) == 1  # nothing for the site without h3


def test_cli_no_http3_flag() -> None:
    args = cli.build_parser().parse_args(["scan", "example.com", "--no-http3"])
    assert cli._options(args).http3_probe is False
    args = cli.build_parser().parse_args(["scan", "example.com"])
    assert cli._options(args).http3_probe is True


def test_web_result_view_reason() -> None:
    pytest.importorskip("fastapi")
    from pqcheckup.web.views import result_view

    reasons = result_view(_tcp_no_tls13_h3_pq())["reasons"]
    assert reasons[-1] == (
        "Browsers using HTTP/3 already get post-quantum key exchange; the regular connection "
        "does not."
    )
    vague = result_view(report_for([_with("endpoint_no_tls13_nginx_ubuntu", None)]))["reasons"]
    assert vague[-1] == "HTTP/3 is offered, so some browsers may see different results."
