"""Dependency manifests and the package knowledge table (IMPLEMENTATION_PLAN.md §6.5)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from pqcheckup import constants
from pqcheckup.code import manifests
from pqcheckup.code.classify import manifest_type
from pqcheckup.models import Context, Severity

from .conftest import scan_fixture

GOLDEN = Path(__file__).resolve().parents[1] / "data" / "golden" / "code_result_mixed.json"
PACKAGES = Path(manifests.__file__).resolve().parents[1] / "knowledge" / "packages.toml"

# (path, line, rule, package) for tests/fixtures/code/manifests — the whole expected result.
EXPECTED = {
    ("dotnet/App.csproj", 3, "DEP-QV", "System.IdentityModel.Tokens.Jwt"),
    ("go/go.mod", 3, "TOOLCHAIN-GO-PRE-124", None),
    ("go/go.mod", 6, "DEP-QV", "github.com/golang-jwt/jwt/v5"),
    ("go/go.mod", 7, "DEP-QV", "golang.org/x/crypto"),
    ("go/go.mod", 8, "DEP-PQ", "github.com/cloudflare/circl"),
    ("gradle/build.gradle.kts", 2, "DEP-QV", "com.auth0:java-jwt"),
    ("gradle/build.gradle.kts", 4, "DEP-QV", "com.hierynomus:sshj"),
    ("ios/Podfile", 3, "DEP-QV", "SwiftyRSA"),
    ("java/pom.xml", 10, "DEP-QV", "org.bouncycastle:bcprov-jdk18on"),
    ("java/pom.xml", 15, "DEP-QV", "io.jsonwebtoken:jjwt-api"),
    ("node/package.json", 5, "DEP-QV", "jsonwebtoken"),
    ("node/package.json", 6, "DEP-WEAK", "crypto-js"),
    ("node/package.json", 10, "DEP-PQ", "@noble/post-quantum"),
    ("php/composer.json", 4, "DEP-QV", "firebase/php-jwt"),
    ("php/composer.json", 5, "DEP-QV", "phpseclib/phpseclib"),
    ("pq/requirements.txt", 1, "DEP-PQ", "kyber-py"),
    ("py/pyproject.toml", 4, "DEP-QV", "cryptography"),
    ("py/pyproject.toml", 7, "DEP-PQ", "liboqs-python"),
    ("py/pyproject.toml", 10, "DEP-QV", "ecdsa"),
    ("py/requirements.txt", 2, "DEP-PYCA-PRE-PQ", "cryptography"),
    ("py/requirements.txt", 2, "DEP-QV", "cryptography"),
    ("py/requirements.txt", 3, "DEP-QV", "PyJWT"),
    ("py/requirements.txt", 5, "DEP-WEAK", "pycrypto"),
    ("ruby/Gemfile", 3, "DEP-QV", "jwt"),
    ("ruby/Gemfile", 4, "DEP-QV", "net-ssh"),
    ("rust/Cargo.toml", 6, "DEP-QV", "rsa"),
    ("rust/Cargo.toml", 7, "DEP-PQ", "ml-kem"),
    ("rust/Cargo.toml", 11, "DEP-WEAK", "md5"),
    ("swiftpm/Package.swift", 7, "DEP-WEAK", "CryptoSwift"),
}


def test_fixture_manifests_match_exactly() -> None:
    result = scan_fixture("manifests")
    got = {
        (f.location.path, f.location.line, f.rule_id, f.evidence.get("package"))
        for f in result.findings
    }
    assert got == EXPECTED
    assert len(result.manifests) == 13
    assert all(f.context == Context.MANIFEST for f in result.findings)
    assert result.stats.languages == {"manifest": 13}


def test_findings_match_golden_shape() -> None:
    golden = {f["rule_id"]: f for f in json.loads(GOLDEN.read_text())["findings"]}
    result = scan_fixture("manifests")
    req = [f for f in result.findings if f.location.path == "py/requirements.txt"]
    dep = next(f for f in req if f.rule_id == "DEP-QV" and f.evidence["package"] == "cryptography")
    pre = next(f for f in req if f.rule_id == "DEP-PYCA-PRE-PQ")
    for mine, rule in ((dep, "DEP-QV"), (pre, "DEP-PYCA-PRE-PQ")):
        want = golden[rule]
        assert mine.title == want["title"]
        assert mine.message == want["message"]
        assert mine.evidence == want["evidence"]
        assert mine.remediation_ids == want["remediation_ids"]
        assert mine.category.value == want["category"]
        assert mine.severity.value == want["severity"]
        assert mine.confidence.value == want["confidence"]


def test_dev_dependencies_are_tagged() -> None:
    result = scan_fixture("manifests")
    tagged = {f.evidence["package"] for f in result.findings if "dev-dependency" in (f.tags or [])}
    assert tagged == {"@noble/post-quantum", "com.hierynomus:sshj", "ecdsa", "md5"}


def test_severities() -> None:
    result = scan_fixture("manifests")
    sev = {f.rule_id: f.severity for f in result.findings}
    assert sev["DEP-QV"] == Severity.LOW
    assert sev["DEP-WEAK"] == Severity.LOW
    assert sev["DEP-PQ"] == Severity.INFO
    assert sev["TOOLCHAIN-GO-PRE-124"] == Severity.INFO


@pytest.mark.parametrize(
    ("spec", "capped"),
    [
        ("==46.0.3", True),
        ("<47", True),
        ("<=46.9", True),
        ("^46.0", True),
        ("~=46.0", True),
        (">=47", False),
        (">=42", False),
        ("==47.0.0", False),
        ("", False),
        ("*", False),
    ],
)
def test_caps_below(spec: str, capped: bool) -> None:
    assert manifests.caps_below(spec, 47) is capped


@pytest.mark.parametrize(
    ("rel", "kind"),
    [
        ("package.json", "npm"),
        ("requirements-dev.txt", "requirements"),
        ("api/pyproject.toml", "pyproject"),
        ("go.mod", "go"),
        ("pom.xml", "maven"),
        ("app/build.gradle", "gradle"),
        ("Gemfile", "gemfile"),
        ("Cargo.toml", "cargo"),
        ("composer.json", "composer"),
        ("Podfile", "podfile"),
        ("Package.swift", "swiftpm"),
        ("src/App.csproj", "csproj"),
        ("README.md", None),
        ("package-lock.json", None),
    ],
)
def test_manifest_type(rel: str, kind: str | None) -> None:
    assert manifest_type(rel) == kind


def test_pom_with_dtd_is_refused() -> None:
    pom = (
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]>'
        "<project><dependencies><dependency><groupId>org.bouncycastle</groupId>"
        "<artifactId>bcprov-jdk18on</artifactId></dependency></dependencies></project>"
    )
    deps, _ = manifests.parse_manifest("maven", pom)
    assert deps == []


def test_broken_manifests_do_not_raise() -> None:
    for kind, text in [
        ("npm", "{not json"),
        ("pyproject", "[project\n"),
        ("cargo", "= = ="),
        ("maven", "<project><unclosed>"),
        ("composer", "[]"),
    ]:
        deps, _ = manifests.parse_manifest(kind, text)
        assert deps == []


def test_packages_table_is_valid() -> None:
    pkgs = manifests.load_packages()
    assert len(pkgs) >= 100
    seen = set()
    for p in pkgs:
        assert p.ecosystem in manifests.ECOSYSTEMS
        assert p.signal in manifests.SIGNALS
        assert p.algorithms and set(p.algorithms) <= set(constants.ALGORITHM_IDS)
        assert set(p.remediation) <= set(constants.REMEDIATION_IDS)
        assert (p.ecosystem, p.name) not in seen
        seen.add((p.ecosystem, p.name))
    with PACKAGES.open("rb") as fh:
        assert tomllib.load(fh)["schema_version"] == 1


def test_every_ecosystem_has_entries() -> None:
    have = {p.ecosystem for p in manifests.load_packages()}
    assert have == set(manifests.ECOSYSTEMS)
