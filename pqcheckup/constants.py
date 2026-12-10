"""Frozen shared constants (IMPLEMENTATION_PLAN.md §3.2).

Coordinator-owned. Builders must not edit this file; send change requests to the coordinator
(IMPLEMENTATION_PLAN.md §10.3). Values come from the research notes, the live-verified
prototype (tools/prototype_hrr_probe.py) or direct observation on 2026-12-06.

Mappings are read-only views (``types.MappingProxyType``) so no module can mutate them at import.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

VERSION = "0.1.1"
DEFAULT_USER_AGENT = f"pqcheckup/{VERSION} (post-quantum readiness check)"
DEFAULT_SSH_IDENT = f"SSH-2.0-pqcheckup_{VERSION}"
PROJECT_URL = ""  # set when the public repository exists

# SHA-256("HelloRetryRequest"), RFC 8446 §4.1.3 / RFC 9846 §4.1.3.
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

# code -> (name, kind); kind ∈ classical | pq_standard | pq_draft | pq_obsolete
TLS_GROUPS: Mapping[int, tuple[str, str]] = MappingProxyType(
    {
        0x001D: ("x25519", "classical"),
        0x0017: ("secp256r1", "classical"),
        0x0018: ("secp384r1", "classical"),
        0x0019: ("secp521r1", "classical"),
        0x001E: ("x448", "classical"),
        0x0100: ("ffdhe2048", "classical"),
        0x0101: ("ffdhe3072", "classical"),
        0x11EC: ("X25519MLKEM768", "pq_standard"),
        0x11EB: ("SecP256r1MLKEM768", "pq_standard"),
        0x11ED: ("SecP384r1MLKEM1024", "pq_standard"),
        0x0200: ("MLKEM512", "pq_standard"),
        0x0201: ("MLKEM768", "pq_standard"),
        0x0202: ("MLKEM1024", "pq_standard"),
        0x11E9: ("SecP256r1MLKEM512", "pq_draft"),
        0x11EA: ("MLKEM512X25519", "pq_draft"),
        0x11EE: ("curveSM2MLKEM768", "pq_draft"),
        0x11EF: ("MLKEM1024X448", "pq_draft"),
        0x6399: ("X25519Kyber768Draft00", "pq_obsolete"),
        0x639A: ("SecP256r1Kyber768Draft00", "pq_obsolete"),
    }
)

# Derived views (pure functions of TLS_GROUPS).
CLASSICAL_GROUPS = frozenset(c for c, (_, k) in TLS_GROUPS.items() if k == "classical")
PQ_STANDARD_GROUPS = frozenset(c for c, (_, k) in TLS_GROUPS.items() if k == "pq_standard")
PQ_DRAFT_GROUPS = frozenset(c for c, (_, k) in TLS_GROUPS.items() if k == "pq_draft")
PQ_OBSOLETE_GROUPS = frozenset(c for c, (_, k) in TLS_GROUPS.items() if k == "pq_obsolete")

PQ_PROBE_GROUPS = (0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202, 0x6399, 0x639A)
CONTROL_GROUPS = (0x001D, 0x0017)
PREFERENCE_PROBE_GROUPS = (0x11EC, 0x001D)
REALISTIC_PROBE_GROUPS = (0x11EC, 0x001D, 0x0017)

TLS13_CIPHER_SUITES = (0x1301, 0x1302, 0x1303)
# Identical to the prototype's signature_algorithms bytes 040308040401050308050501080606010807.
TLS13_SIG_ALGS = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807)
# Verified 2026-12-06 against OpenSSL 3.6.5:
#   /opt/homebrew/bin/openssl ciphers -V 'ALL:@SECLEVEL=0'
# 0x00FF is TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746), a signalling value, not a real suite.
LEGACY_CIPHER_SUITES = (
    0xC02B,
    0xC02F,
    0xC02C,
    0xC030,
    0xCCA9,
    0xCCA8,
    0xC009,
    0xC013,
    0xC00A,
    0xC014,
    0x009C,
    0x009D,
    0x002F,
    0x0035,
    0x00FF,
)

ALERTS: Mapping[int, str] = MappingProxyType(
    {
        40: "handshake_failure",
        47: "illegal_parameter",
        70: "protocol_version",
        71: "insufficient_security",
        86: "inappropriate_fallback",
        109: "missing_extension",
        112: "unrecognized_name",
    }
)
GROUP_REJECT_ALERTS = frozenset({40, 71})
DOWNGRADE_TLS12 = b"DOWNGRD\x01"
DOWNGRADE_TLS11 = b"DOWNGRD\x00"

SSH_PQ_KEX = frozenset(
    {
        "mlkem768x25519-sha256",
        "mlkem768nistp256-sha256",
        "mlkem1024nistp384-sha384",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "mlkem512-sha256",
        "mlkem768-sha256",
        "mlkem1024-sha384",
    }
)
SSH_PSEUDO_KEX = frozenset(
    {"ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com"}
)
SSH_WEAK_KEX_HIGH = frozenset(
    {"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "rsa1024-sha1"}
)
SSH_WEAK_KEX_MEDIUM = frozenset({"diffie-hellman-group14-sha1"})
SSH_PQ_HOSTKEY_PREFIX = "ssh-mldsa"
SSH_WEAK_HOSTKEY_HIGH = frozenset({"ssh-dss"})
SSH_WEAK_HOSTKEY_MEDIUM = frozenset({"ssh-rsa"})

_KEY_OIDS: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10046.2.1": "DH",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
# SLH-DSA (FIPS 205): 2.16.840.1.101.3.4.3.20-.31 and .35-.46
for _arc in (*range(20, 32), *range(35, 47)):
    _KEY_OIDS[f"2.16.840.1.101.3.4.3.{_arc}"] = "SLH-DSA"
# Composite ML-DSA (RFC 10073): 1.3.6.1.5.5.7.6.37-.54
for _arc in range(37, 55):
    _KEY_OIDS[f"1.3.6.1.5.5.7.6.{_arc}"] = "Composite-ML-DSA"
KEY_OIDS: Mapping[str, str] = MappingProxyType(_KEY_OIDS)
del _arc

SIG_HASH_OIDS: Mapping[str, str] = MappingProxyType(
    {
        "1.2.840.113549.1.1.4": "MD5",
        "1.2.840.113549.1.1.5": "SHA-1",
        "1.2.840.113549.1.1.11": "SHA-256",
        "1.2.840.113549.1.1.12": "SHA-384",
        "1.2.840.10045.4.3.2": "SHA-256",
        "1.2.840.10045.4.3.3": "SHA-384",
    }
)
CURVE_OIDS: Mapping[str, str] = MappingProxyType(
    {
        "1.2.840.10045.3.1.7": "P-256",
        "1.3.132.0.34": "P-384",
        "1.3.132.0.35": "P-521",
        "1.3.132.0.10": "secp256k1",
    }
)

PLATFORM_KEYS = (
    "cloudflare",
    "fastly",
    "akamai",
    "cloudfront",
    "aws_elb",
    "aws_apigw",
    "azure_front_door",
    "gcp_lb",
    "google_frontend",
    "vercel",
    "sucuri",
    "github",
    "litespeed",
    "nginx",
    "apache",
    "iis",
    "caddy",
    "traefik",
    "envoy",
    "haproxy",
    "openssl",
    "ubuntu",
    "debian",
    "rhel",
    "amazon_linux",
    "alpine",
    "windows",
    "openssh",
    "dropbear",
    "macos",
)
PLATFORM_LAYERS = (
    "cdn",
    "load_balancer",
    "web_server",
    "tls_library",
    "os",
    "ssh_server",
    "hosting",
)  # also the remediation-selection order (§7.2)

ALGORITHM_IDS = (
    "RSA",
    "DSA",
    "DH",
    "ECDH",
    "ECDSA",
    "Ed25519",
    "Ed448",
    "X25519",
    "X448",
    "secp256k1",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA",
    "Composite-ML-DSA",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "X-Wing",
    "Kyber-prestandard",
    "Dilithium-prestandard",
    "SPHINCS+-prestandard",
    "FN-DSA",
    "LMS",
    "XMSS",
    "AES-128",
    "AES-256",
    "AES",
    "AES-ECB",
    "ChaCha20-Poly1305",
    "3DES",
    "DES",
    "RC4",
    "RC2",
    "Blowfish",
    "MD4",
    "MD5",
    "SHA-1",
    "SHA-224",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA-3",
    "RIPEMD-160",
    "HMAC-MD5",
    "HMAC-SHA1",
    "SSLv3",
    "TLS1.0",
    "TLS1.1",
    "JWT-none",
    "UNKNOWN-ASYM",
)

REMEDIATION_IDS = (
    "tls.generic_hybrid",
    "tls.enable_tls13",
    "tls.disable_legacy_versions",
    "openssl.upgrade_35",
    "nginx.hybrid",
    "apache.hybrid",
    "haproxy.hybrid",
    "caddy.hybrid",
    "traefik.hybrid",
    "envoy.hybrid",
    "iis.hybrid",
    "cloudflare.pq",
    "fastly.origin_pq",
    "akamai.origin_pq",
    "aws.elb_pq_policy",
    "aws.apigw_pq_policy",
    "aws.cloudfront_pq",
    "gcp.lb_pq",
    "azure.frontdoor_pq",
    "vercel.pq",
    "provider.ask_pq",
    "distro.ubuntu",
    "distro.debian",
    "distro.rhel",
    "distro.amazon_linux",
    "distro.alpine",
    "cert.no_public_pq_yet",
    "cert.replace_weak",
    "cert.fix_invalid",
    "openssh.pq_kex",
    "openssh.remove_weak",
    "macos.ssh_client_pq_first",
    "dropbear.upgrade",
    "code.python.pyca_pq",
    "code.python.ssl_groups",
    "code.go.curve_preferences",
    "code.java.named_groups",
    "code.node.tls_groups",
    "code.dotnet.pq",
    "code.rust.rustls_pq",
    "code.swift.cryptokit_pq",
    "code.jwt.alg_agility",
    "code.kex_to_mlkem",
    "code.replace_weak_primitive",
    "code.rsa_min_size",
    "code.private_key_committed",
    "config.openssl_cnf_groups",
)

FRAMEWORKS = ("sama", "pci", "dora", "eu", "us-fed", "uk", "ca", "au", "cnsa")
OUTPUT_FORMATS = ("html", "json", "cbom", "sarif", "md")
OUTPUT_FILENAMES: Mapping[str, str] = MappingProxyType(
    {
        "html": "pqcheckup-report.html",
        "json": "pqcheckup-report.json",
        "cbom": "pqcheckup-cbom.json",
        "sarif": "pqcheckup-results.sarif",
        "md": "pqcheckup-summary.md",
    }
)
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
GRADE_ORDER = ("A", "B", "C", "D", "F")
REPORT_SCHEMA_VERSION = "1.0"
RUBRIC_VERSION = "1"
