"""Platform fingerprints (IMPLEMENTATION_PLAN §5.6, §9 row "fingerprint")."""

from __future__ import annotations

import tomllib
from importlib import resources

import pytest

from pqcheckup import constants
from pqcheckup.errors import KnowledgeError
from pqcheckup.models import (
    CertInfo,
    CertResult,
    Confidence,
    EndpointResult,
    PlatformMatch,
    SshResult,
)
from pqcheckup.net.fingerprint import detect_platforms, load_rules, parse_rules
from tests.conftest import golden_stems, load_golden


def _keys(matches: list[PlatformMatch]) -> list[str]:
    return [m.key for m in matches]


# Header sets observed live on 2026-12-06 (trimmed to the identifying headers). The Sucuri set
# came from a live Sucuri-fronted site; its host is replaced by a reserved name.
OBSERVED = {
    "google.com": (
        {"server": "gws", "content-type": "text/html; charset=UTF-8"},
        "google_frontend",
    ),
    "cloudflare.com": ({"server": "cloudflare", "cf-ray": "9a1b2c3d4e5f6a7b-KHI"}, "cloudflare"),
    "sucuri-edge.example": ({"server": "Sucuri/Cloudproxy", "x-sucuri-id": "18015"}, "sucuri"),
    "github.com": ({"server": "github.com", "content-type": "text/html; charset=utf-8"}, "github"),
}


@pytest.mark.parametrize("host", list(OBSERVED))
def test_observed_header_sets(host: str) -> None:
    headers, key = OBSERVED[host]
    matches = detect_platforms(headers, None, None)
    assert _keys(matches) == [key]
    assert matches[0].confidence == Confidence.HIGH


def test_cf_ray_alone_is_cloudflare() -> None:
    assert _keys(detect_platforms({"cf-ray": "x"}, None, None)) == ["cloudflare"]


def test_apache_ubuntu_openssl_gives_three_matches() -> None:
    server = "Apache/2.4.58 (Ubuntu) OpenSSL/3.0.13"
    matches = detect_platforms({"server": server}, None, None)
    assert [(m.key, m.layer, m.version) for m in matches] == [
        ("apache", "web_server", "2.4.58"),
        ("openssl", "tls_library", "3.0.13"),
        ("ubuntu", "os", None),
    ]
    assert all(m.evidence == f"server: {server}" for m in matches)


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"server": "nginx/1.18.0 (Ubuntu)"}, [("nginx", "1.18.0"), ("ubuntu", None)]),
        ({"server": "nginx"}, [("nginx", None)]),
        ({"server": "openresty/1.25.3.1"}, [("nginx", None)]),
        ({"server": "Microsoft-IIS/10.0"}, [("iis", "10.0"), ("windows", None)]),
        ({"server": "awselb/2.0"}, [("aws_elb", "2.0")]),
        (
            {"x-amz-cf-id": "abc", "via": "1.1 abc.cloudfront.net (CloudFront)"},
            [("cloudfront", None)],
        ),
        ({"x-amz-apigw-id": "abc="}, [("aws_apigw", None)]),
        ({"x-azure-ref": "20261206T"}, [("azure_front_door", None)]),
        ({"x-vercel-id": "bom1::abc", "server": "Vercel"}, [("vercel", None)]),
        ({"server": "Caddy"}, [("caddy", None)]),
        ({"server": "envoy"}, [("envoy", None)]),
        ({"server": "AkamaiGHost"}, [("akamai", None)]),
        ({"server": "LiteSpeed"}, [("litespeed", None)]),
        ({"via": "1.1 google"}, [("gcp_lb", None)]),
        ({"server": "Google Frontend"}, [("google_frontend", None)]),
        ({"x-served-by": "cache-khi1234-KHI", "x-fastly-request-id": "f"}, [("fastly", None)]),
        (
            {"server": "Apache/2.4.62 (Red Hat Enterprise Linux) OpenSSL/3.2.2"},
            [("apache", "2.4.62"), ("openssl", "3.2.2"), ("rhel", None)],
        ),
        ({"server": "Apache/2.4.65 (Debian)"}, [("apache", "2.4.65"), ("debian", None)]),
        ({"server": "Apache"}, [("apache", None)]),
        ({"server": "SomethingElse/1.0", "x-powered-by": "PHP/8.3"}, []),
        ({}, []),
    ],
)
def test_convention_rules(headers: dict[str, str], expected: list[tuple[str, str | None]]) -> None:
    assert [(m.key, m.version) for m in detect_platforms(headers, None, None)] == expected


def test_header_names_are_case_insensitive() -> None:
    assert _keys(detect_platforms({"Server": "cloudflare"}, None, None)) == ["cloudflare"]


def _cert(issuer_org: str | None) -> CertResult:
    leaf = CertInfo(
        position=0,
        subject="CN=x",
        issuer=f"CN=Amazon RSA 2048 M02,O={issuer_org}",
        issuer_org=issuer_org,
        serial_hex="01",
        not_before="2026-01-01T00:00:00Z",
        not_after="2027-01-01T00:00:00Z",
        lifetime_days=365,
        days_remaining=200,
        key_algorithm="RSA",
        key_size=2048,
        key_oid="1.2.840.113549.1.1.1",
        signature_algorithm="sha256WithRSAEncryption",
        signature_oid="1.2.840.113549.1.1.11",
        sha256_fingerprint="00",
        spki_sha256="00",
        is_ca=False,
        self_signed=False,
    )
    return CertResult(trusted=True, hostname_match=True, chain=[leaf], chain_source="verified")


def test_amazon_issuer_is_low_confidence_elb() -> None:
    matches = detect_platforms({}, _cert("Amazon"), None)
    assert [(m.key, m.confidence) for m in matches] == [("aws_elb", Confidence.LOW)]
    assert matches[0].evidence == "certificate issuer O: Amazon"
    # A server header naming the ELB upgrades the same key to high confidence.
    both = detect_platforms({"server": "awselb/2.0"}, _cert("Amazon"), None)
    assert [(m.key, m.confidence, m.version) for m in both] == [("aws_elb", Confidence.HIGH, "2.0")]
    assert detect_platforms({}, _cert("Let's Encrypt"), None) == []


def test_ssh_banner_rules() -> None:
    ssh = SshResult(reachable=True, port=22, banner="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")
    matches = detect_platforms({}, None, ssh)
    assert [(m.key, m.layer, m.version) for m in matches] == [
        ("ubuntu", "os", None),
        ("openssh", "ssh_server", "9.6p1"),
    ]
    win = SshResult(reachable=True, port=22, banner="SSH-2.0-OpenSSH_for_Windows_9.5")
    assert [(m.key, m.version) for m in detect_platforms({}, None, win)] == [
        ("windows", None),
        ("openssh", "9.5"),
    ]
    github = SshResult(reachable=True, port=22, banner="SSH-2.0-91c8027f")
    assert detect_platforms({}, None, github) == []
    dropbear = SshResult(reachable=True, port=22, banner="SSH-2.0-dropbear_2022.83")
    assert [(m.key, m.version) for m in detect_platforms({}, None, dropbear)] == [
        ("dropbear", "2022.83")
    ]


def test_dedupe_keeps_highest_confidence() -> None:
    ssh = SshResult(reachable=True, port=22, banner="SSH-2.0-OpenSSH_for_Windows_9.5")
    matches = detect_platforms({"server": "Microsoft-IIS/10.0"}, None, ssh)
    windows = [m for m in matches if m.key == "windows"]
    assert len(windows) == 1 and windows[0].confidence == Confidence.HIGH


@pytest.mark.parametrize("name", [n for n in golden_stems() if n.startswith("endpoint_")])
def test_reproduces_golden_platforms(name: str) -> None:
    ep = load_golden(name)
    assert isinstance(ep, EndpointResult)
    assert detect_platforms(ep.http_headers, ep.cert, ep.ssh) == ep.platforms


# --------------------------------------------------------------------------- knowledge file
def test_packaged_rules_are_valid_and_cover_every_platform_name() -> None:
    rules = load_rules()
    assert len(rules) >= 30
    assert {r.platform for r in rules} <= set(constants.PLATFORM_KEYS)
    text = resources.files("pqcheckup.knowledge").joinpath("fingerprints.toml").read_text()
    data = tomllib.loads(text)
    assert set(data["names"]) == set(constants.PLATFORM_KEYS)
    observed = {r.id for r in rules if r.observed and r.observed.startswith("2026-12-06")}
    assert {
        "hdr-server-cloudflare",
        "hdr-server-sucuri",
        "hdr-server-gws",
        "hdr-server-github",
    } <= observed


BASE_RULE = {
    "id": "r1",
    "platform": "nginx",
    "layer": "web_server",
    "source": "header",
    "field": "server",
    "pattern": "^nginx",
    "confidence": "high",
}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"platform": "unknown"}, "unknown platform"),
        ({"layer": "cloud"}, "unknown layer"),
        ({"source": "body"}, "unknown source"),
        ({"field": "Server"}, "lower-case field"),
        ({"pattern": "("}, "bad pattern"),
        ({"pattern": "(?P<v>x)"}, "named group"),
        ({"confidence": "certain"}, "bad confidence"),
        ({"extra": 1}, "unknown keys"),
    ],
)
def test_parse_rules_validation(change: dict[str, object], message: str) -> None:
    rule = {**BASE_RULE, **change}
    with pytest.raises(KnowledgeError, match=message):
        parse_rules({"schema_version": 1, "names": {"nginx": "nginx"}, "rule": [rule]})


def test_parse_rules_rejects_duplicates_and_bad_schema() -> None:
    with pytest.raises(KnowledgeError, match="duplicate id"):
        parse_rules(
            {"schema_version": 1, "names": {"nginx": "nginx"}, "rule": [BASE_RULE, BASE_RULE]}
        )
    with pytest.raises(KnowledgeError, match="schema_version"):
        parse_rules({"schema_version": 2, "rule": [BASE_RULE]})
    with pytest.raises(KnowledgeError, match="display name"):
        parse_rules({"schema_version": 1, "names": {}, "rule": [BASE_RULE]})
    with pytest.raises(KnowledgeError, match="only valid for header"):
        parse_rules(
            {
                "schema_version": 1,
                "names": {"nginx": "nginx"},
                "rule": [{**BASE_RULE, "source": "ssh_banner"}],
            }
        )
