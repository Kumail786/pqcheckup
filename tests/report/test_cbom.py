"""CycloneDX 1.6 CBOM (§7.7): strict schema validity and mapping rules."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator
from typing import Any

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqcheckup.models import GroupResult, GroupSupport
from pqcheckup.report import render
from pqcheckup.report.cbom import build_cbom
from tests.conftest import golden_stems
from tests.risk.factories import combined_report, endpoint, golden_report, report_for

VALIDATOR = JsonStrictValidator(SchemaVersion.V1_6)
FORBIDDEN_17 = {
    "algorithmFamily",
    "ellipticCurve",
    "certificateFileExtension",
    "tlsGroups",
    "tlsSignatureSchemes",
}


def _walk(node: Any, path: str = "") -> Iterator[tuple[str, str, Any]]:
    if isinstance(node, dict):
        for k, v in node.items():
            yield path, k, v
            yield from _walk(v, f"{path}/{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk(v, f"{path}[{i}]")


def _valid(text: str) -> None:
    error = VALIDATOR.validate_str(text)
    assert error is None, error


@pytest.mark.parametrize("name", ["combined", *golden_stems()])
def test_strictly_valid(name: str) -> None:
    report = combined_report() if name == "combined" else golden_report(name)
    text = render(report, "cbom")
    _valid(text)
    data = json.loads(text)
    assert data["specVersion"] == "1.6" and data["bomFormat"] == "CycloneDX"
    assert data["serialNumber"].startswith("urn:uuid:")
    assert data["metadata"]["tools"]["components"][0]["name"] == "pqcheckup"
    assert data["metadata"]["component"]["name"] == f"pqcheckup scan {report.scan_id}"
    for path, key, _value in _walk(data):
        assert key not in FORBIDDEN_17, f"{path}/{key}"
        if path.endswith("certificateProperties"):
            assert key not in {"serialNumber", "fingerprint"}
        if path.endswith("relatedCryptoMaterialProperties"):
            assert key != "value"
    refs = [c["bom-ref"] for c in data["components"]]
    assert len(refs) == len(set(refs))
    known = {*refs, data["metadata"]["component"]["bom-ref"]}
    for dep in data["dependencies"]:
        assert dep["ref"] in known
        assert set(dep["dependsOn"]) <= known


def test_negative_control_validator_is_strict() -> None:
    data = build_cbom(golden_report("endpoint_pq_default_legacy"))
    proto = next(c for c in data["components"] if c["bom-ref"].startswith("crypto/protocol/tls@"))
    proto["cryptoProperties"]["protocolProperties"]["tlsGroups"] = ["X25519MLKEM768"]
    assert VALIDATOR.validate_str(json.dumps(data)) is not None


def test_mapping_details() -> None:
    data = build_cbom(golden_report("endpoint_pq_default_legacy"))
    comps = {c["bom-ref"]: c for c in data["components"]}
    assert "target:google.com:443" in comps
    tls13 = comps["crypto/protocol/tls@1.3/google.com:443"]
    proto = tls13["cryptoProperties"]["protocolProperties"]
    assert proto["type"] == "tls" and proto["version"] == "1.3"
    assert proto["cipherSuites"][0]["identifiers"] == ["0x13", "0x01"]
    props = {p["name"]: p["value"] for p in tls13["properties"]}
    assert props["pqcheckup:tls:preferred_group"] == "X25519MLKEM768"
    assert "x25519" in props["pqcheckup:tls:supported_groups"]
    assert "crypto/protocol/tls@1.0/google.com:443" in comps  # legacy versions accepted
    hybrid = comps["crypto/algorithm/x25519mlkem768"]
    alg = hybrid["cryptoProperties"]["algorithmProperties"]
    assert alg["primitive"] == "kem" and alg["nistQuantumSecurityLevel"] == 3
    hprops = {p["name"]: p["value"] for p in hybrid["properties"]}
    assert hprops["pqcheckup:hybrid_components"] == "ML-KEM-768,X25519"
    classical = comps["crypto/algorithm/x25519"]["cryptoProperties"]["algorithmProperties"]
    assert classical["primitive"] == "key-agree" and classical["nistQuantumSecurityLevel"] == 0
    certs = [c for r, c in comps.items() if r.startswith("crypto/certificate/google.com/sha256:")]
    assert certs
    cp = certs[0]["cryptoProperties"]["certificateProperties"]
    assert cp["certificateFormat"] == "X.509"
    assert cp["subjectPublicKeyRef"] in comps and cp["signatureAlgorithmRef"] in comps
    key = comps[cp["subjectPublicKeyRef"]]["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert key["type"] == "public-key" and key["format"] == "SubjectPublicKeyInfo"
    root_dep = next(d for d in data["dependencies"] if d["ref"] == "target:google.com:443")
    assert tls13["bom-ref"] in root_dep["dependsOn"]


def test_ssh_and_code_mapping() -> None:
    data = build_cbom(report_for([endpoint("endpoint_classical_ssh_pq")], None))
    ssh = next(c for c in data["components"] if c["bom-ref"].startswith("crypto/protocol/ssh/"))
    proto = ssh["cryptoProperties"]["protocolProperties"]
    assert proto["type"] == "ssh" and proto["version"] == "2.0" and proto["cryptoRefArray"]
    names = {p["name"] for p in ssh["properties"]}
    assert {"pqcheckup:ssh:kex_algorithms", "pqcheckup:ssh:host_key_algorithms"} <= names

    code = build_cbom(golden_report("code_result_mixed"))
    comps = {c["bom-ref"]: c for c in code["components"]}
    assert "target:code:acme-payments" in comps
    rsa = comps["crypto/algorithm/code/rsa"]
    locations = [o["location"] for o in rsa["evidence"]["occurrences"]]
    assert "app/auth/tokens.py#L42" in locations
    keys = [c for r, c in comps.items() if r.startswith("crypto/key/code/")]
    assert len(keys) == 1
    material = keys[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert material["type"] == "private-key" and material["size"] == 1024
    props = {p["name"] for p in keys[0]["properties"]}
    assert {"pqcheckup:fingerprint", "pqcheckup:path"} <= props


def test_obsolete_group_property_and_determinism() -> None:
    ep = endpoint("endpoint_pq_default_sucuri")
    assert ep.tls is not None
    kyber = GroupResult(
        code=0x6399,
        name="X25519Kyber768Draft00",
        kind="pq_obsolete",
        support=GroupSupport.SUPPORTED,
    )
    groups = [g for g in ep.tls.groups if g.code != 0x6399] + [kyber]
    ep = dataclasses.replace(ep, tls=dataclasses.replace(ep.tls, groups=groups))
    report = report_for([ep])
    text = render(report, "cbom")
    _valid(text)
    comp = next(c for c in json.loads(text)["components"] if c["name"] == "X25519Kyber768Draft00")
    assert {"name": "pqcheckup:status", "value": "obsolete"} in comp["properties"]
    assert render(report, "cbom") == text
