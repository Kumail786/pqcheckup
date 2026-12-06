"""Remediation selection (§7.2): detected platforms only, layer order, at most 3."""

from __future__ import annotations

import itertools

import pytest

from pqcheckup import constants
from pqcheckup.knowledge import load_knowledge
from pqcheckup.models import Confidence, PlatformMatch
from pqcheckup.risk.endpoint_findings import ENDPOINT_RULE_IDS
from pqcheckup.risk.remediation_select import select
from tests.risk.factories import endpoint

KB = load_knowledge()
LAYERS = {
    "cloudflare": "cdn",
    "fastly": "cdn",
    "google_frontend": "cdn",
    "aws_elb": "load_balancer",
    "nginx": "web_server",
    "apache": "web_server",
    "iis": "web_server",
    "openssl": "tls_library",
    "ubuntu": "os",
    "windows": "os",
    "openssh": "ssh_server",
    "dropbear": "ssh_server",
    "github": "hosting",
}


def plat(key: str, version: str | None = None) -> PlatformMatch:
    return PlatformMatch(
        key=key,
        name=key,
        layer=LAYERS[key],
        version=version,
        evidence=f"test {key}",
        confidence=Confidence.HIGH,
    )


def test_apache_golden_order(golden_expected: dict) -> None:
    ep = endpoint("endpoint_apache_openssl30")
    expected = golden_expected["endpoint_apache_openssl30"]["remediation_TLS-KEX-CLASSICAL"]
    assert select("TLS-KEX-CLASSICAL", ep.platforms, KB) == expected
    assert expected == ["apache.hybrid", "openssl.upgrade_35", "distro.ubuntu"]


def test_when_condition_on_openssl_version() -> None:
    assert "openssl.upgrade_35" in select("TLS-KEX-CLASSICAL", [plat("openssl", "3.0.13")], KB)
    assert "openssl.upgrade_35" in select("TLS-KEX-CLASSICAL", [plat("openssl")], KB)
    newer = select("TLS-KEX-CLASSICAL", [plat("openssl", "3.5.1")], KB)
    assert "openssl.upgrade_35" not in newer
    assert newer == ["tls.generic_hybrid", "provider.ask_pq"]  # nothing left: generic


def test_generic_fallback_when_nothing_detected() -> None:
    assert select("TLS-KEX-CLASSICAL", [], KB) == ["tls.generic_hybrid", "provider.ask_pq"]
    assert select("TLS-KEX-CLASSICAL", [plat("github")], KB) == [
        "tls.generic_hybrid",
        "provider.ask_pq",
    ]
    assert select("TLS-LEGACY-VERSION", [], KB) == ["tls.disable_legacy_versions"]
    assert select("CERT-QV-SIG", [plat("nginx")], KB) == ["cert.no_public_pq_yet"]
    assert select("SSH-MACOS-CLIENT-CLASSICAL", [], KB) == ["macos.ssh_client_pq_first"]


def test_no_tls13_leads_with_enable_tls13() -> None:
    assert select("TLS-NO-TLS13", [], KB) == ["tls.enable_tls13", "provider.ask_pq"]
    assert select("TLS-NO-TLS13", [plat("nginx"), plat("ubuntu")], KB) == [
        "tls.enable_tls13",
        "nginx.hybrid",
        "distro.ubuntu",
    ]


def test_layer_order_and_limit() -> None:
    platforms = [plat("ubuntu"), plat("openssl", "3.0.2"), plat("nginx"), plat("cloudflare")]
    got = select("TLS-KEX-CLASSICAL", platforms, KB)
    assert got == ["cloudflare.pq", "nginx.hybrid", "openssl.upgrade_35"]
    assert len(got) <= 3


def test_origin_leg_uses_that_platform() -> None:
    assert select("TLS-CDN-ORIGIN-LEG", [plat("fastly")], KB) == ["fastly.origin_pq"]
    assert select("TLS-CDN-ORIGIN-LEG", [plat("google_frontend")], KB) == ["provider.ask_pq"]


def test_ssh_selection() -> None:
    assert select("SSH-KEX-CLASSICAL", [plat("openssh")], KB) == ["openssh.pq_kex"]
    assert select("SSH-KEX-CLASSICAL", [plat("dropbear")], KB) == ["dropbear.upgrade"]
    assert select("SSH-KEX-CLASSICAL", [], KB) == ["provider.ask_pq"]
    assert select("SSH-KEX-WEAK", [], KB) == ["openssh.remove_weak"]


def test_iis_matches_windows_too() -> None:
    assert select("TLS-PQ-NOT-PREFERRED", [plat("windows")], KB) == ["iis.hybrid"]


@pytest.mark.parametrize("rule", ENDPOINT_RULE_IDS)
def test_never_advice_for_undetected_platform(rule: str) -> None:
    keys = ["cloudflare", "nginx", "openssl", "ubuntu", "openssh", "iis"]
    for n in range(3):
        for combo in itertools.combinations(keys, n):
            detected = set(combo)
            got = select(rule, [plat(k) for k in combo], KB)
            assert len(got) <= 3
            assert set(got) <= set(constants.REMEDIATION_IDS)
            for rid in got:
                rem = KB.remediations[rid]
                assert rem.is_generic or set(rem.platforms) & detected, (rule, combo, rid)
