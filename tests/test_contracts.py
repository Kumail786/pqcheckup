"""Contract tests for the frozen Phase 0 files (IMPLEMENTATION_PLAN.md §2 step 4).

These must stay green for the whole project: they pin the models, constants, serialisation,
stub signatures and golden data that all four workstreams build against.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import inspect
import json
import re
import subprocess
import sys
from dataclasses import fields, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

import pqcheckup
from pqcheckup import constants, errors, models, serialization
from pqcheckup.models import (
    Category,
    Confidence,
    Context,
    EndpointResult,
    GradeResult,
    GroupSupport,
    IpPolicy,
    KexStatus,
    ProbeOutcome,
    Report,
    ScanOptions,
    Severity,
    Summary,
    ToolInfo,
)
from tests.conftest import GOLDEN_DIR, ROOT, golden_stems, load_golden
from tests.helpers import pki

EXPECTED_GOLDENS = {
    "endpoint_pq_default_legacy",
    "endpoint_classical_ssh_pq",
    "endpoint_pq_default_sucuri",
    "endpoint_no_tls13_nginx_ubuntu",
    "endpoint_apache_openssl30",
    "endpoint_pq_not_preferred_iis",
    "endpoint_weak_cert",
    "endpoint_inconclusive",
    "code_result_mixed",
}


def _load_tool(name: str) -> ModuleType:
    path = ROOT / "tools" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_pqcheckup_tools_{name}", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------- golden data
def test_all_golden_files_present() -> None:
    assert set(golden_stems()) == EXPECTED_GOLDENS


@pytest.mark.parametrize("name", sorted(EXPECTED_GOLDENS))
def test_golden_round_trip(name: str) -> None:
    raw = json.loads((GOLDEN_DIR / f"{name}.json").read_text(encoding="utf-8"))
    obj = load_golden(name)  # strict: unknown fields fail
    assert serialization.to_jsonable(obj) == raw
    again = serialization.from_dict(type(obj), json.loads(serialization.dumps(obj)), strict=True)
    assert again == obj


def test_golden_files_match_generator() -> None:
    files = _load_tool("make_golden").build_all()
    stale = [
        n for n, content in files.items() if (GOLDEN_DIR / n).read_text(encoding="utf-8") != content
    ]
    assert not stale, f"regenerate with `python tools/make_golden.py`: {stale}"


def test_expected_toml_covers_every_golden(golden_expected: dict[str, dict[str, object]]) -> None:
    assert set(golden_expected) == EXPECTED_GOLDENS
    grades = {*constants.GRADE_ORDER, "?"}
    for name, exp in golden_expected.items():
        if name.startswith("endpoint_"):
            assert exp["grade"] in grades
            assert exp["base"] in {*constants.GRADE_ORDER, ""}
            assert KexStatus(exp["kex_status"])
            ep = load_golden(name)
            assert isinstance(ep, EndpointResult) and ep.tls is not None
            assert ep.tls.kex_status == exp["kex_status"]
        else:
            assert exp["code_grade"] in grades


@pytest.mark.parametrize("name", sorted(n for n in EXPECTED_GOLDENS if n.startswith("endpoint_")))
def test_golden_endpoints_use_known_ids(name: str) -> None:
    ep = load_golden(name)
    assert isinstance(ep, EndpointResult)
    assert ep.scanned_at.endswith("Z")
    for p in ep.platforms:
        assert p.key in constants.PLATFORM_KEYS
        assert p.layer in constants.PLATFORM_LAYERS
    assert all(k == k.lower() for k in ep.http_headers)
    if ep.tls:
        for g in ep.tls.groups:
            assert constants.TLS_GROUPS[g.code] == (g.name, g.kind)
        if ep.tls.preferred_group is not None:
            assert ep.tls.preferred_group in constants.TLS_GROUPS
    if ep.cert:
        assert ep.cert.chain_source in {"verified", "unverified", "leaf_only"}
        for c in ep.cert.chain:
            assert c.key_algorithm in constants.ALGORITHM_IDS
            assert c.not_after.endswith("Z") and c.not_before.endswith("Z")
            assert constants.SIG_HASH_OIDS[c.signature_oid] == c.signature_hash
    if ep.ssh:
        assert set(ep.ssh.pq_kex) <= constants.SSH_PQ_KEX


def test_golden_code_result_uses_known_ids() -> None:
    result = load_golden("code_result_mixed")
    assert not isinstance(result, EndpointResult)
    assert result.findings
    for f in result.findings:
        assert f.algorithm is None or f.algorithm in constants.ALGORITHM_IDS
        assert set(f.remediation_ids) <= set(constants.REMEDIATION_IDS)
        assert f.target == result.root_label
        assert len(f.id) == 16 and int(f.id, 16) >= 0
    assert len({f.id for f in result.findings}) == len(result.findings)
    # Key material is metadata only.
    blob = (GOLDEN_DIR / "code_result_mixed.json").read_text(encoding="utf-8")
    assert "BEGIN" not in blob and "PRIVATE KEY-----" not in blob


# --------------------------------------------------------------------------- constants
def test_hrr_random_is_sha256_of_label() -> None:
    assert hashlib.sha256(b"HelloRetryRequest").digest() == constants.HRR_RANDOM


def test_tls_group_tables_are_consistent() -> None:
    kinds = {"classical", "pq_standard", "pq_draft", "pq_obsolete"}
    assert {k for _, k in constants.TLS_GROUPS.values()} == kinds
    probed = set(constants.PQ_PROBE_GROUPS)
    # Every standard and obsolete PQ group is probed; drafts are names only; classical never.
    assert probed == constants.PQ_STANDARD_GROUPS | constants.PQ_OBSOLETE_GROUPS
    assert not probed & (constants.CLASSICAL_GROUPS | constants.PQ_DRAFT_GROUPS)
    every = (
        constants.CLASSICAL_GROUPS
        | constants.PQ_STANDARD_GROUPS
        | constants.PQ_DRAFT_GROUPS
        | constants.PQ_OBSOLETE_GROUPS
    )
    assert every == set(constants.TLS_GROUPS)
    for tup in (
        constants.CONTROL_GROUPS,
        constants.PREFERENCE_PROBE_GROUPS,
        constants.REALISTIC_PROBE_GROUPS,
    ):
        assert set(tup) <= set(constants.TLS_GROUPS)
    assert set(constants.CONTROL_GROUPS) <= constants.CLASSICAL_GROUPS
    assert constants.PREFERENCE_PROBE_GROUPS[0] == 0x11EC
    assert constants.TLS_GROUPS[0x11EC] == ("X25519MLKEM768", "pq_standard")
    assert len({name for name, _ in constants.TLS_GROUPS.values()}) == len(constants.TLS_GROUPS)


def test_wire_constants_match_prototype() -> None:
    source = (ROOT / "tools" / "prototype_hrr_probe.py").read_text(encoding="utf-8")
    sig_hex = b"".join(x.to_bytes(2, "big") for x in constants.TLS13_SIG_ALGS).hex()
    assert sig_hex == "040308040401050308050501080606010807"
    assert sig_hex in source
    assert constants.HRR_RANDOM.hex().upper() in source
    assert "\\x13\\x01\\x13\\x02\\x13\\x03" in source
    assert constants.TLS13_CIPHER_SUITES == (0x1301, 0x1302, 0x1303)


def test_constant_lists_are_unique_and_aligned() -> None:
    for seq in (
        constants.REMEDIATION_IDS,
        constants.ALGORITHM_IDS,
        constants.PLATFORM_KEYS,
        constants.PLATFORM_LAYERS,
        constants.FRAMEWORKS,
        constants.OUTPUT_FORMATS,
        constants.LEGACY_CIPHER_SUITES,
    ):
        assert len(seq) == len(set(seq))
    assert tuple(constants.OUTPUT_FILENAMES) == constants.OUTPUT_FORMATS
    severities = tuple(reversed([s.value for s in Severity]))
    grades = tuple(g.value for g in models.Grade if g.value != "?")
    assert severities == constants.SEVERITY_ORDER
    assert grades == constants.GRADE_ORDER
    assert set(constants.KEY_OIDS.values()) <= {*constants.ALGORITHM_IDS, "EC"}
    assert constants.KEY_OIDS["2.16.840.1.101.3.4.3.20"] == "SLH-DSA"
    assert constants.KEY_OIDS["2.16.840.1.101.3.4.3.46"] == "SLH-DSA"
    assert "2.16.840.1.101.3.4.3.32" not in constants.KEY_OIDS
    assert constants.KEY_OIDS["1.3.6.1.5.5.7.6.37"] == "Composite-ML-DSA"
    assert constants.KEY_OIDS["1.3.6.1.5.5.7.6.54"] == "Composite-ML-DSA"
    assert constants.SSH_PQ_KEX.isdisjoint(constants.SSH_PSEUDO_KEX)
    assert constants.GROUP_REJECT_ALERTS.issubset(constants.ALERTS)


def test_constant_mappings_are_read_only() -> None:
    with pytest.raises(TypeError):
        constants.TLS_GROUPS[0x9999] = ("x", "classical")  # type: ignore[index]


def test_versions_agree() -> None:
    assert pqcheckup.__version__ == constants.VERSION
    assert importlib.metadata.version("pqcheckup") == constants.VERSION
    assert constants.VERSION in constants.DEFAULT_USER_AGENT
    expected_ident = f"SSH-2.0-pqcheckup_{constants.VERSION}"
    assert expected_ident == constants.DEFAULT_SSH_IDENT


# --------------------------------------------------------------------------- enums
@pytest.mark.parametrize(
    ("enum", "values"),
    [
        (Severity, ["critical", "high", "medium", "low", "info"]),
        (Confidence, ["high", "medium", "low"]),
        (Category, ["QV-KEX", "QV-SIG", "QV-UNK", "WEAK", "PQ", "SYM", "SECRET", "HYGIENE"]),
        (
            Context,
            [
                "endpoint",
                "prod",
                "config",
                "manifest",
                "test",
                "example",
                "docs",
                "vendored",
                "generated",
                "minified",
            ],
        ),
        (IpPolicy, ["any", "public_only"]),
        (
            ProbeOutcome,
            [
                "hrr",
                "server_hello",
                "alert",
                "closed",
                "reset",
                "timeout",
                "malformed",
                "error",
                "skipped",
            ],
        ),
        (GroupSupport, ["supported", "not_supported", "inconclusive", "not_tested"]),
        (
            KexStatus,
            [
                "pq_default",
                "pq_supported_not_preferred",
                "pq_obsolete_only",
                "classical_only",
                "no_tls13",
                "inconclusive",
                "unreachable",
            ],
        ),
        (models.Grade, ["A", "B", "C", "D", "F", "?"]),
    ],
)
def test_enum_values_are_stable(enum: type, values: list[str]) -> None:
    assert [m.value for m in enum] == values


# --------------------------------------------------------------------------- models
def test_every_model_is_a_dataclass_with_legal_defaults() -> None:
    for name in dir(models):
        obj = getattr(models, name)
        if isinstance(obj, type) and is_dataclass(obj):
            for f in fields(obj):
                assert f.name.isidentifier()


def test_scan_options_defaults_and_hashable() -> None:
    o = ScanOptions()
    assert (o.tls_port, o.ssh, o.ssh_port, o.timeout_s, o.endpoint_budget_s) == (
        443,
        False,
        22,
        6.0,
        45.0,
    )
    assert o.ip_policy is IpPolicy.ANY and o.frameworks == ("all",)
    assert o.user_agent == constants.DEFAULT_USER_AGENT
    assert hash(o) == hash(ScanOptions())
    with pytest.raises(AttributeError):
        o.ssh = True  # type: ignore[misc]


def test_make_finding_id_is_stable() -> None:
    a = models.make_finding_id("TLS-KEX-CLASSICAL", "github.com:443")
    assert a == hashlib.sha256(b"TLS-KEX-CLASSICAL|github.com:443|||").hexdigest()[:16]
    b = models.make_finding_id("PY-RSA-KEYGEN", "repo", "a.py", 3, "k")
    assert b == hashlib.sha256(b"PY-RSA-KEYGEN|repo|a.py|3|k").hexdigest()[:16]
    assert a != b and len(b) == 16


def test_utc_timestamp_format() -> None:
    assert models.utc_timestamp(datetime(2026, 12, 6, 12, 0, 1, 999, tzinfo=UTC)) == (
        "2026-12-06T12:00:01Z"
    )
    with pytest.raises(ValueError):
        models.utc_timestamp(datetime(2026, 12, 6))


def test_group_helpers() -> None:
    assert models.group_name(0x11EC) == "X25519MLKEM768"
    assert models.group_name(0x1234) == "0x1234"
    assert models.group_kind(0x6399) == "pq_obsolete"
    assert models.group_kind(0x1234) == "unknown"


# --------------------------------------------------------------------------- serialization
def _minimal_report() -> Report:
    ep = load_golden("endpoint_pq_default_legacy")
    assert isinstance(ep, EndpointResult)
    return Report(
        report_schema_version=constants.REPORT_SCHEMA_VERSION,
        tool=ToolInfo("pqcheckup", constants.VERSION, "2026-12-06"),
        scan_id="AAAAAAAAAAAAAAAAAAAAAA",
        generated_at="2026-12-06T12:00:00Z",
        options=ScanOptions(frameworks=("sama", "pci"), code_exclude=("vendor/**",)),
        summary=Summary(
            overall_grade=models.Grade.B,
            headline="h",
            domain_grades={"google.com:443": GradeResult(grade=models.Grade.B)},
        ),
        endpoints=[ep],
        methodology={"rubric_version": "1", "probes": ["control:x25519"], "n": 3},
    )


def test_report_round_trip_restores_tuples_and_enums() -> None:
    report = _minimal_report()
    text = serialization.dumps(report)
    back = serialization.load_report(text, strict=True)
    assert back == report
    assert back.options.frameworks == ("sama", "pci")
    assert isinstance(back.summary.overall_grade, models.Grade)
    assert serialization.load_report(json.loads(text)) == report
    assert json.loads(text)["options"]["ip_policy"] == "any"


def test_loaders_accept_paths(tmp_path: Path) -> None:
    p = tmp_path / "r.json"
    p.write_text(serialization.dumps(_minimal_report()), encoding="utf-8")
    assert serialization.load_report(p).scan_id == "AAAAAAAAAAAAAAAAAAAAAA"


def test_from_dict_errors() -> None:
    good = serialization.to_jsonable(_minimal_report())
    with pytest.raises(ValueError, match="unknown field"):
        serialization.from_dict(Report, {**good, "extra": 1}, strict=True)
    assert serialization.from_dict(Report, {**good, "extra": 1}).scan_id  # lenient by default
    missing = dict(good)
    del missing["scan_id"]
    with pytest.raises(ValueError, match="scan_id"):
        serialization.from_dict(Report, missing)
    bad_enum = json.loads(json.dumps(good))
    bad_enum["summary"]["overall_grade"] = "Z"
    with pytest.raises(ValueError, match="Grade"):
        serialization.from_dict(Report, bad_enum)
    bad_type = json.loads(json.dumps(good))
    bad_type["endpoints"][0]["port"] = "443"
    with pytest.raises(ValueError, match="port"):
        serialization.from_dict(Report, bad_type)


def test_to_jsonable_refuses_bytes() -> None:
    with pytest.raises(TypeError, match="bytes"):
        serialization.to_jsonable({"k": b"secret"})


# --------------------------------------------------------------------------- errors
def test_error_hierarchy() -> None:
    for cls in (
        errors.InvalidTarget,
        errors.ResolutionError,
        errors.BlockedAddress,
        errors.ArchiveRejected,
        errors.RuleError,
        errors.KnowledgeError,
    ):
        assert issubclass(cls, errors.PqcheckupError)
    e = errors.BlockedAddress("localhost", "127.0.0.1", "loopback")
    assert (e.host, e.ip, e.reason) == ("localhost", "127.0.0.1", "loopback")
    assert "blocked" in str(e) and "loopback" in str(e)
    assert errors.ArchiveRejected("zip bomb").reason == "zip bomb"


# --------------------------------------------------------------------------- stub signatures
def _sig(fn: object) -> list[tuple[str, str, bool]]:
    return [
        (p.name, p.kind.name, p.default is not inspect.Parameter.empty)
        for p in inspect.signature(fn).parameters.values()  # type: ignore[arg-type]
    ]


POS, KW = "POSITIONAL_OR_KEYWORD", "KEYWORD_ONLY"

FROZEN_SIGNATURES = {
    "pqcheckup.api.scan": [
        ("domains", POS, True),
        ("code_path", KW, True),
        ("options", KW, True),
        ("progress", KW, True),
    ],
    "pqcheckup.api.scan_endpoints": [
        ("targets", POS, False),
        ("options", POS, False),
        ("progress", POS, True),
    ],
    "pqcheckup.api.scan_code_path": [
        ("path", POS, False),
        ("options", POS, False),
        ("progress", POS, True),
    ],
    "pqcheckup.api.build_report": [
        ("endpoints", POS, False),
        ("code", POS, False),
        ("options", POS, False),
        ("scan_id", KW, True),
        ("now", KW, True),
    ],
    "pqcheckup.api.render": [("report", POS, False), ("fmt", POS, False)],
    "pqcheckup.api.write_outputs": [
        ("report", POS, False),
        ("formats", POS, False),
        ("out_dir", POS, False),
    ],
    "pqcheckup.net.scan.parse_target": [
        ("text", POS, False),
        ("default_port", KW, True),
        ("allow_ip", KW, True),
    ],
    "pqcheckup.net.scan.scan_endpoint": [
        ("spec", POS, False),
        ("options", POS, False),
        ("progress", POS, True),
    ],
    "pqcheckup.net.scan.scan_endpoints": [
        ("specs", POS, False),
        ("options", POS, False),
        ("progress", POS, True),
    ],
    "pqcheckup.code.sources.open_directory": [("path", POS, False), ("exclude", KW, True)],
    "pqcheckup.code.sources.open_zip": [
        ("path", POS, False),
        ("limits", KW, True),
        ("exclude", KW, True),
        ("label", KW, True),
    ],
    "pqcheckup.code.engine.scan_code": [
        ("source", POS, False),
        ("options", POS, False),
        ("progress", POS, True),
    ],
    "pqcheckup.risk.grading.grade_endpoint": [("ep", POS, False), ("findings", POS, False)],
    "pqcheckup.risk.grading.grade_code": [("findings", POS, False)],
    "pqcheckup.risk.grading.overall_grade": [("grades", POS, False)],
    "pqcheckup.risk.engine.build_report": [
        ("endpoints", POS, False),
        ("code", POS, False),
        ("options", POS, False),
        ("scan_id", KW, True),
        ("now", KW, True),
    ],
    # ``audience`` (Dec 2026 claims audit): optional, so existing callers are unaffected.
    "pqcheckup.report.render": [
        ("report", POS, False),
        ("fmt", POS, False),
        ("audience", KW, True),
    ],
    "pqcheckup.report.render_html": [
        ("report", POS, False),
        ("standalone", KW, True),
        ("audience", KW, True),
    ],
    "pqcheckup.web.app.create_app": [("settings", POS, True), ("scanner", KW, True)],
    "pqcheckup.web.app.run": [("argv", POS, True)],
}


@pytest.mark.parametrize("qualname", sorted(FROZEN_SIGNATURES))
def test_frozen_signatures(qualname: str) -> None:
    module_name, _, attr = qualname.rpartition(".")
    fn = getattr(importlib.import_module(module_name), attr)
    assert _sig(fn) == FROZEN_SIGNATURES[qualname]


def test_contract_types_in_stub_modules() -> None:
    from pqcheckup.code.sources import CodeSource, SourceFile, ZipLimits
    from pqcheckup.ports import ScannerPort
    from pqcheckup.risk import grading

    assert ZipLimits() == ZipLimits(20_000, 200 * 2**20, 5 * 2**20, 100)
    assert [f.name for f in fields(SourceFile)] == ["rel_path", "size", "read"]
    assert {"iter_files", "__enter__", "__exit__"} <= set(dir(CodeSource))
    assert {"scan_endpoint", "scan_code", "build_report"} <= set(dir(ScannerPort))
    for name in ("RUBRIC_BASE", "RUBRIC_CAPS", "RUBRIC_CODE"):
        assert isinstance(getattr(grading, name), list)


def test_api_is_reexported_lazily() -> None:
    from pqcheckup import api

    assert pqcheckup.scan is api.scan
    assert set(pqcheckup.__all__) >= {"scan", "build_report", "render", "write_outputs"}
    with pytest.raises(AttributeError):
        _ = pqcheckup.no_such_thing  # type: ignore[attr-defined]
    # Importing the contracts must not import the API (prevents circular imports in builders).
    code = (
        "import sys, pqcheckup.models, pqcheckup.serialization; "
        "print('pqcheckup.api' in sys.modules)"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, cwd=ROOT
    )
    assert out.stdout.strip() == "False"


# --------------------------------------------------------------------------- test PKI helper
def test_pki_ca_signed_leaf_verifies() -> None:
    ca = pki.make_ca()
    leaf_pem, key_pem = pki.make_cert(ca, "localhost", san=["localhost", "127.0.0.1"])
    leaf = x509.load_pem_x509_certificate(leaf_pem)
    leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(ca[0]))
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["localhost"]
    assert b"PRIVATE KEY" in key_pem


def test_pki_weak_rsa1024_sha1() -> None:
    pem, _ = pki.make_cert(None, "weak.test", key="rsa-1024", sig_hash="sha1")
    cert = x509.load_pem_x509_certificate(pem)
    assert cert.signature_algorithm_oid.dotted_string == "1.2.840.113549.1.1.5"
    assert cert.public_key().key_size == 1024  # type: ignore[union-attr]
    cert.public_key().verify(  # type: ignore[union-attr,call-arg]
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        hashes.SHA1(),  # noqa: S303
    )
    with pytest.raises(ValueError, match="RSA"):
        pki.make_cert(None, "x.test", key="ec-p256", sig_hash="sha1")


@pytest.mark.parametrize(
    ("key", "key_oid"),
    [
        ("mldsa65", "2.16.840.1.101.3.4.3.18"),
        ("ed25519", "1.3.101.112"),
        ("rsa-2048", "1.2.840.113549.1.1.1"),
        ("ec-p256", "1.2.840.10045.2.1"),
    ],
)
def test_pki_key_kinds(key: pki.KeyKind, key_oid: str) -> None:
    pem, _ = pki.make_cert(None, f"{key}.test", key=key)
    cert = x509.load_pem_x509_certificate(pem)
    assert cert.public_key_algorithm_oid.dotted_string == key_oid
    assert constants.KEY_OIDS[key_oid] in {*constants.ALGORITHM_IDS, "EC"}


def test_pki_expired_window() -> None:
    pem, _ = pki.make_cert(
        None,
        "expired.test",
        not_before=datetime(2024, 1, 1, tzinfo=UTC),
        not_after=datetime(2025, 1, 1, tzinfo=UTC),
    )
    assert x509.load_pem_x509_certificate(pem).not_valid_after_utc.year == 2025


# --------------------------------------------------------------------------- OpenSSL fixture
@pytest.mark.openssl
def test_openssl_fixture_finds_pq_capable_openssl(openssl_bin: str) -> None:
    out = subprocess.run(
        [openssl_bin, "version"], capture_output=True, text=True, check=True
    ).stdout
    # OpenSSL 3.5+ (first with ML-KEM) or any later major, e.g. 4.x.
    m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    assert m, out
    assert (int(m[1]), int(m[2])) >= (3, 5), out
    groups = subprocess.run(
        [openssl_bin, "list", "-tls-groups"], capture_output=True, text=True, check=True
    ).stdout
    assert "X25519MLKEM768" in groups
