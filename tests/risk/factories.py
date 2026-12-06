"""Report factories shared by tests/risk and tests/report (golden data, fixed clock)."""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence

from pqcheckup.models import (
    CodeScanResult,
    Confidence,
    EndpointResult,
    PlatformMatch,
    Report,
    ScanOptions,
)
from pqcheckup.risk.engine import build_report
from tests.conftest import FIXED_NOW, golden_stems, load_golden

INJECT = "<script>x</script>"


def endpoint(name: str) -> EndpointResult:
    ep = load_golden(name)
    assert isinstance(ep, EndpointResult)
    return ep


def code_result(name: str = "code_result_mixed") -> CodeScanResult:
    code = load_golden(name)
    assert isinstance(code, CodeScanResult)
    return code


def endpoint_stems() -> list[str]:
    return [s for s in golden_stems() if s.startswith("endpoint_")]


def all_endpoints() -> list[EndpointResult]:
    return [endpoint(s) for s in endpoint_stems()]


def report_for(
    endpoints: Sequence[EndpointResult] = (),
    code: CodeScanResult | None = None,
    options: ScanOptions | None = None,
    scan_id: str = "TESTSCAN",
) -> Report:
    return build_report(
        list(endpoints), code, options or ScanOptions(), scan_id=scan_id, now=FIXED_NOW
    )


def golden_report(stem: str, options: ScanOptions | None = None) -> Report:
    if stem.startswith("code_"):
        return report_for([], code_result(stem), options, scan_id=f"golden-{stem}")
    return report_for([endpoint(stem)], None, options, scan_id=f"golden-{stem}")


def combined_report(options: ScanOptions | None = None) -> Report:
    return report_for(all_endpoints(), code_result(), options or ScanOptions(ssh=True))


def injected_endpoint() -> EndpointResult:
    """An endpoint whose attacker-controlled fields all carry a script tag."""
    ep = endpoint("endpoint_classical_ssh_pq")
    assert ep.cert is not None and ep.ssh is not None
    leaf = dataclasses.replace(
        ep.cert.chain[0], subject=f"CN={INJECT}", issuer=f"O={INJECT}", san_dns=[INJECT]
    )
    cert = dataclasses.replace(ep.cert, chain=[leaf, *ep.cert.chain[1:]], verify_error=INJECT)
    ssh = dataclasses.replace(ep.ssh, banner=f"SSH-2.0-{INJECT}", software=INJECT)
    platform = PlatformMatch(
        key="nginx",
        name=f"nginx {INJECT}",
        layer="web_server",
        version=INJECT,
        evidence=f"server: {INJECT}",
        confidence=Confidence.HIGH,
    )
    return dataclasses.replace(
        ep,
        host=f"{INJECT}.example",
        cert=cert,
        ssh=ssh,
        http_headers={"server": INJECT, "x-evil": f'"><img src=x onerror=alert(1)>{INJECT}'},
        platforms=[platform],
        error=INJECT,
    )
