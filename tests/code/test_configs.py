"""Config parsers and config rules (IMPLEMENTATION_PLAN.md §6.3, workstream B)."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqcheckup.code import configs
from pqcheckup.code.classify import config_type
from pqcheckup.code.engine import scan_code
from pqcheckup.code.rules import load_rules
from pqcheckup.code.sources import open_directory
from pqcheckup.models import Category, CodeScanResult, Context, ScanOptions, Severity

from .conftest import load_expect, scan_fixture


def _scan_tree(root: Path, files: dict[str, str]) -> CodeScanResult:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    with open_directory(root) as source:
        return scan_code(source, ScanOptions())


def _hits(ctype: str, text: str, path: str = "x") -> list[tuple[str, int]]:
    directives = configs.parse_config(ctype, path, text)
    hits = configs.evaluate(ctype, directives, load_rules().for_config(ctype))
    return sorted((h.rule.id, h.directive.line) for h in hits)


def test_config_fixture_matches_expectations_exactly() -> None:
    result = scan_fixture("config")
    expect = load_expect("config")
    found = {(f.location.path, f.location.line, f.rule_id): f for f in result.findings}
    wanted = {(e["file"], e["line"], e["rule"]): e for e in expect["expect"]}
    assert set(found) == set(wanted)
    for key, e in wanted.items():
        assert found[key].severity.value == e["severity"], key
        assert found[key].context == Context.CONFIG
    tn_files = {n["file"] for n in expect["negative"]}
    assert len(expect["negative"]) >= 6
    assert not [f for f in result.findings if f.location.path in tn_files]


def test_every_config_rule_has_a_fixture() -> None:
    covered = {e["rule"] for e in load_expect("config")["expect"]}
    assert {r.id for r in load_rules().config} <= covered


def test_apple_crypto_conf_prepend_is_classical_first(tmp_path: Path) -> None:
    result = _scan_tree(tmp_path, {"etc/ssh/crypto.conf": "KexAlgorithms ^ecdh-sha2-nistp256\n"})
    [finding] = result.findings
    assert finding.rule_id == "CFG-SSH-KEX-CLASSICAL-FIRST"
    assert finding.category == Category.QV_KEX
    assert finding.severity == Severity.MEDIUM
    assert "macos.ssh_client_pq_first" in finding.remediation_ids
    assert finding.evidence == {"directive": "kexalgorithms", "value": "^ecdh-sha2-nistp256"}


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("KexAlgorithms ^mlkem768x25519-sha256", []),
        ("KexAlgorithms=^sntrup761x25519-sha512", []),
        ("KexAlgorithms +ecdh-sha2-nistp256", []),
        ("KexAlgorithms curve25519-sha256", ["CFG-SSH-KEX-NO-PQ"]),
        ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", []),
        ("KexAlgorithms curve25519-sha256,mlkem768x25519-sha256", ["CFG-SSH-KEX-CLASSICAL-FIRST"]),
        ("KexAlgorithms -sntrup761x25519-sha512@openssh.com", ["CFG-SSH-KEX-PQ-REMOVED"]),
    ],
)
def test_ssh_kex_variants(line: str, expected: list[str]) -> None:
    assert [rule for rule, _ in _hits("ssh", line + "\n")] == expected


def test_alb_https_listener_without_ssl_policy(tmp_path: Path) -> None:
    tf = (
        'resource "aws_lb_listener" "web" {\n'
        '  protocol = "HTTPS"\n'
        "  port     = 443\n"
        "}\n"
        'resource "aws_lb_listener" "plain" {\n'
        '  protocol = "HTTP"\n'
        "}\n"
    )
    result = _scan_tree(tmp_path, {"infra/lb.tf": tf})
    [finding] = result.findings
    assert finding.rule_id == "CFG-TF-ALB-DEFAULT-POLICY"
    assert finding.location.line == 1
    assert finding.evidence == {"block": "aws_lb_listener web", "missing": "ssl_policy"}
    assert finding.remediation_ids[0] == "aws.elb_pq_policy"


def test_nginx_evidence_matches_golden_shape(tmp_path: Path) -> None:
    conf = "server {\n  ssl_ecdh_curve X25519:prime256v1:secp384r1;\n}\n"
    result = _scan_tree(tmp_path, {"nginx.conf": conf})
    [finding] = result.findings
    assert finding.rule_id == "CFG-NGINX-CURVE-NO-PQ"
    assert finding.evidence == {
        "directive": "ssl_ecdh_curve",
        "value": "X25519:prime256v1:secp384r1",
    }
    assert finding.remediation_ids == ["nginx.hybrid", "openssl.upgrade_35"]


def test_nginx_parser_blocks_quotes_and_multiline() -> None:
    text = (
        "http {  # comment ; {\n"
        "  server {\n"
        '    ssl_ciphers "HIGH:!aNULL"\n'
        "                ;\n"
        "    ssl_ecdh_curve 'X25519:P-256';\n"
        "  }\n"
        "}\n"
    )
    ds = configs.parse_config("nginx", "nginx.conf", text)
    by_name = {d.name: d for d in ds}
    assert by_name["ssl_ciphers"].line == 3
    assert by_name["ssl_ciphers"].block == ("http", "server")
    assert by_name["ssl_ecdh_curve"].args == ("X25519:P-256",)
    assert _hits("nginx", text) == [("CFG-NGINX-CURVE-NO-PQ", 5)]


@pytest.mark.parametrize(
    ("ctype", "text"),
    [
        ("nginx", "ssl_ecdh_curve {{ curves }};\n"),
        ("nginx", "ssl_ecdh_curve $curves;\n"),
        ("terraform", 'resource "aws_lb_listener" "x" {\n  ssl_policy = var.policy\n}\n'),
        ("terraform", 'resource "aws_lb_listener" "x" {\n  ssl_policy = "${local.p}"\n}\n'),
        ("ssh", "KexAlgorithms ${KEX}\n"),
    ],
)
def test_unresolved_values_are_not_judged(ctype: str, text: str) -> None:
    assert _hits(ctype, text) == []


def test_apache_continuation_and_sections() -> None:
    text = "<VirtualHost *:443>\n  SSLProtocol all \\\n    -SSLv3\n</VirtualHost>\n"
    ds = configs.parse_config("apache", "httpd.conf", text)
    [d] = ds
    assert (d.name, d.line, d.block) == ("sslprotocol", 2, ("virtualhost *:443",))
    assert _hits("apache", text) == [("CFG-APACHE-LEGACY-PROTOCOL", 2)]


def test_openssl_section_scoping() -> None:
    text = "[ca]\ndefault_bits = 1024\n[req]\ndefault_bits = 4096\n"
    assert _hits("openssl", text) == []
    assert _hits("openssl", "[ req ]\ndefault_bits = 1024\n") == [("CFG-OPENSSL-REQ-WEAK", 2)]


def test_terraform_heredoc_and_comments_are_skipped() -> None:
    text = (
        'resource "tls_private_key" "k" {\n'
        "  # rsa_bits = 512\n"
        "  /* rsa_bits = 512 */\n"
        "  description = <<EOT\n"
        "rsa_bits = 512\n"
        "EOT\n"
        "  rsa_bits = 4096\n"
        "}\n"
    )
    assert _hits("terraform", text) == []


@pytest.mark.parametrize(
    ("rel", "text", "expected"),
    [
        ("etc/ssh/sshd_config", "", "ssh"),
        ("etc/ssh/sshd_config.d/10-pq.conf", "KexAlgorithms x\n", "ssh"),
        ("etc/ssh/crypto.conf", "KexAlgorithms ^ecdh-sha2-nistp256\n", "ssh"),
        ("deploy/site.conf", "server {\n  listen 443 ssl;\n}\n", "nginx"),
        ("conf/httpd.conf", "", "apache"),
        ("haproxy.cfg", "", "haproxy"),
        ("etc/ssl/openssl.cnf", "", "openssl"),
        ("infra/main.tf", "", "terraform"),
        ("notes/random.conf", "just text\n", None),
    ],
)
def test_config_type_detection(rel: str, text: str, expected: str | None) -> None:
    assert config_type(rel, text) == expected


def test_config_in_test_path_is_capped_low(tmp_path: Path) -> None:
    result = _scan_tree(tmp_path, {"tests/data/nginx.conf": "ssl_protocols TLSv1;\n"})
    [finding] = result.findings
    assert finding.context == Context.TEST
    assert finding.severity == Severity.LOW
