"""Generate tests/data/golden/*.json and EXPECTED.toml (IMPLEMENTATION_PLAN.md §2 step 8).

Golden files are synthetic, contract-shaped instances modelled on hosts observed on 2026-12-06.
They are NOT live assertions. Output is deterministic (no randomness, fixed clock), so

    python tools/make_golden.py          # (re)write the files
    python tools/make_golden.py --check  # exit 1 if the files on disk differ

``tests/test_contracts.py`` runs the --check comparison, so any model change that is not
followed by regenerating the golden files fails the suite.

Expected grades live in ``EXPECTED.toml`` next to the JSON files; workstreams C and D assert
against them.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from datetime import UTC, datetime
from pathlib import Path

from pqcheckup import constants
from pqcheckup.models import (
    Category,
    CertInfo,
    CertResult,
    CodeScanResult,
    CodeStats,
    Confidence,
    Context,
    EndpointResult,
    Finding,
    GroupResult,
    GroupSupport,
    KexStatus,
    KeyMaterial,
    Location,
    PlatformMatch,
    ProbeOutcome,
    ProbeResult,
    Severity,
    SshResult,
    TlsResult,
    TlsVersions,
    make_finding_id,
    utc_timestamp,
)
from pqcheckup.serialization import dumps

ROOT = Path(__file__).resolve().parent.parent
GOLDEN_DIR = ROOT / "tests" / "data" / "golden"
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
SCANNED_AT = utc_timestamp(NOW)

KEY_OID = {"RSA": "1.2.840.113549.1.1.1", "ECDSA": "1.2.840.10045.2.1"}
SIG_OID = {
    "sha256WithRSAEncryption": "1.2.840.113549.1.1.11",
    "sha384WithRSAEncryption": "1.2.840.113549.1.1.12",
    "sha1WithRSAEncryption": "1.2.840.113549.1.1.5",
    "ecdsa-with-SHA256": "1.2.840.10045.4.3.2",
    "ecdsa-with-SHA384": "1.2.840.10045.4.3.3",
}


# --------------------------------------------------------------------------- builders
def _fp(*parts: str) -> str:
    return hashlib.sha256("|".join(("golden", *parts)).encode()).hexdigest()


def _iso(day: str) -> str:
    return f"{day}T00:00:00Z"


def _days(a: datetime, b: datetime) -> int:
    return (b - a).days


def cert(
    position: int,
    subject: str,
    issuer: str,
    *,
    issuer_org: str | None,
    not_before: str,
    not_after: str,
    key_algorithm: str,
    key_size: int | None,
    curve: str | None,
    signature_algorithm: str,
    is_ca: bool = False,
    self_signed: bool = False,
    san_dns: list[str] | None = None,
) -> CertInfo:
    nb = datetime.fromisoformat(not_before).replace(tzinfo=UTC)
    na = datetime.fromisoformat(not_after).replace(tzinfo=UTC)
    sig_hash = constants.SIG_HASH_OIDS[SIG_OID[signature_algorithm]]
    return CertInfo(
        position=position,
        subject=subject,
        issuer=issuer,
        issuer_org=issuer_org,
        serial_hex=_fp("serial", subject, not_before)[:32],
        not_before=_iso(not_before),
        not_after=_iso(not_after),
        lifetime_days=_days(nb, na),
        days_remaining=_days(NOW, na),
        key_algorithm=key_algorithm,
        key_size=key_size,
        curve=curve,
        key_oid=KEY_OID[key_algorithm],
        signature_algorithm=signature_algorithm,
        signature_oid=SIG_OID[signature_algorithm],
        signature_hash=sig_hash,
        sha256_fingerprint=_fp("cert", subject, not_before),
        spki_sha256=_fp("spki", subject),
        is_ca=is_ca,
        self_signed=self_signed,
        san_dns=san_dns or [],
    )


def hrr(name: str, offered: list[int], group: int, ms: int) -> ProbeResult:
    return ProbeResult(
        name=name,
        outcome=ProbeOutcome.HRR,
        offered_groups=offered,
        key_share_groups=[],
        is_hrr=True,
        selected_version=0x0304,
        selected_group=group,
        cipher_suite=0x1301,
        elapsed_ms=ms,
    )


def alert(name: str, offered: list[int], code: int, ms: int, attempts: int = 1) -> ProbeResult:
    return ProbeResult(
        name=name,
        outcome=ProbeOutcome.ALERT,
        offered_groups=offered,
        key_share_groups=[],
        alert=code,
        attempts=attempts,
        elapsed_ms=ms,
        detail=constants.ALERTS.get(code, ""),
    )


def server_hello(
    name: str,
    offered: list[int],
    shares: list[int],
    *,
    version: int,
    group: int | None,
    share_len: int | None,
    cipher: int,
    ms: int,
) -> ProbeResult:
    return ProbeResult(
        name=name,
        outcome=ProbeOutcome.SERVER_HELLO,
        offered_groups=offered,
        key_share_groups=shares,
        selected_version=version,
        selected_group=group,
        server_share_len=share_len,
        cipher_suite=cipher,
        elapsed_ms=ms,
    )


def groups(
    supported: set[int], *, reject_alert: int = 40, tested: bool = True
) -> list[GroupResult]:
    out = []
    for code in constants.PQ_PROBE_GROUPS:
        name, kind = constants.TLS_GROUPS[code]
        label = f"group:0x{code:04x}"
        if not tested:
            out.append(
                GroupResult(code=code, name=name, kind=kind, support=GroupSupport.NOT_TESTED)
            )
        elif code in supported:
            out.append(
                GroupResult(
                    code=code,
                    name=name,
                    kind=kind,
                    support=GroupSupport.SUPPORTED,
                    probe=hrr(label, [code], code, 41),
                )
            )
        else:
            out.append(
                GroupResult(
                    code=code,
                    name=name,
                    kind=kind,
                    support=GroupSupport.NOT_SUPPORTED,
                    probe=alert(label, [code], reject_alert, 38),
                )
            )
    return out


def legacy(tls12: bool, tls11: bool, tls10: bool) -> list[ProbeResult]:
    out = []
    for label, version, ok in (
        ("version:tls1.2", 0x0303, tls12),
        ("version:tls1.1", 0x0302, tls11),
        ("version:tls1.0", 0x0301, tls10),
    ):
        offered = [0x001D, 0x0017, 0x0018]
        if ok:
            cipher = 0xC02F if version == 0x0303 else 0xC013
            out.append(
                server_hello(
                    label,
                    offered,
                    [],
                    version=version,
                    group=None,
                    share_len=None,
                    cipher=cipher,
                    ms=44,
                )
            )
        else:
            out.append(alert(label, offered, 70, 39))
    return out


def modern_tls(
    *,
    kex_status: KexStatus,
    supported: set[int],
    preferred: int,
    tls10: bool = False,
    tls11: bool = False,
) -> TlsResult:
    """TLS 1.3 + 1.2 server; ``preferred`` is what a client offering 0x11EC+x25519 gets."""
    realistic_share = 1120 if preferred == 0x11EC else 32
    return TlsResult(
        reachable=True,
        kex_status=kex_status,
        versions=TlsVersions(tls1_0=tls10, tls1_1=tls11, tls1_2=True, tls1_3=True),
        control=hrr("control:x25519", [0x001D], 0x001D, 36),
        groups=groups(supported),
        preference=hrr("preference", list(constants.PREFERENCE_PROBE_GROUPS), preferred, 37),
        realistic=server_hello(
            "realistic",
            list(constants.REALISTIC_PROBE_GROUPS),
            [0x11EC, 0x001D],
            version=0x0304,
            group=preferred,
            share_len=realistic_share,
            cipher=0x1301,
            ms=52,
        ),
        realistic_status="ok",
        preferred_group=preferred,
        preferred_group_name=constants.TLS_GROUPS[preferred][0],
        legacy_probes=legacy(True, tls11, tls10),
    )


def platform(
    key: str,
    name: str,
    layer: str,
    evidence: str,
    version: str | None = None,
    confidence: Confidence = Confidence.HIGH,
) -> PlatformMatch:
    return PlatformMatch(
        key=key, name=name, layer=layer, version=version, evidence=evidence, confidence=confidence
    )


# --------------------------------------------------------------------------- endpoints
def endpoint_pq_default_legacy() -> EndpointResult:
    """Modelled on google.com: X25519MLKEM768 preferred, TLS 1.0/1.1 still accepted."""
    return EndpointResult(
        host="google.com",
        port=443,
        ip="142.250.181.238",
        resolved_ips=["142.250.181.238", "2a00:1450:4001:82b::200e"],
        tls=modern_tls(
            kex_status=KexStatus.PQ_DEFAULT,
            supported={0x11EC},
            preferred=0x11EC,
            tls10=True,
            tls11=True,
        ),
        cert=CertResult(
            trusted=True,
            hostname_match=True,
            chain=[
                cert(
                    0,
                    "CN=*.google.com",
                    "CN=WR2,O=Google Trust Services,C=US",
                    issuer_org="Google Trust Services",
                    not_before="2026-11-10",
                    not_after="2027-02-02",
                    key_algorithm="ECDSA",
                    key_size=256,
                    curve="P-256",
                    signature_algorithm="sha256WithRSAEncryption",
                    san_dns=["*.google.com", "google.com"],
                ),
                cert(
                    1,
                    "CN=WR2,O=Google Trust Services,C=US",
                    "CN=GTS Root R1,O=Google Trust Services LLC,C=US",
                    issuer_org="Google Trust Services LLC",
                    not_before="2023-12-13",
                    not_after="2029-02-20",
                    key_algorithm="RSA",
                    key_size=2048,
                    curve=None,
                    signature_algorithm="sha256WithRSAEncryption",
                    is_ca=True,
                ),
            ],
            chain_source="verified",
            negotiated_protocol="TLSv1.3",
            negotiated_cipher="TLS_AES_256_GCM_SHA384",
        ),
        http_status=301,
        http_headers={
            "server": "gws",
            "location": "https://www.google.com/",
            "content-type": "text/html; charset=UTF-8",
        },
        platforms=[platform("google_frontend", "Google Front End", "cdn", "server: gws")],
        scanned_at=SCANNED_AT,
        duration_ms=2140,
    )


def endpoint_classical_ssh_pq() -> EndpointResult:
    """Modelled on github.com (+ :22): x25519-only TLS, PQ-first SSH, ssh-rsa still offered."""
    kex = [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "kex-strict-s-v00@openssh.com",
    ]
    return EndpointResult(
        host="github.com",
        port=443,
        ip="140.82.121.4",
        resolved_ips=["140.82.121.4"],
        tls=modern_tls(kex_status=KexStatus.CLASSICAL_ONLY, supported=set(), preferred=0x001D),
        cert=CertResult(
            trusted=True,
            hostname_match=True,
            chain=[
                cert(
                    0,
                    "CN=github.com",
                    "CN=Sectigo ECC Domain Validation Secure Server CA,O=Sectigo Limited,"
                    "L=Salford,ST=Greater Manchester,C=GB",
                    issuer_org="Sectigo Limited",
                    not_before="2026-02-05",
                    not_after="2027-02-05",
                    key_algorithm="ECDSA",
                    key_size=256,
                    curve="P-256",
                    signature_algorithm="ecdsa-with-SHA256",
                    san_dns=["github.com", "www.github.com"],
                ),
                cert(
                    1,
                    "CN=Sectigo ECC Domain Validation Secure Server CA,O=Sectigo Limited,"
                    "L=Salford,ST=Greater Manchester,C=GB",
                    "CN=USERTrust ECC Certification Authority,O=The USERTRUST Network,"
                    "L=Jersey City,ST=New Jersey,C=US",
                    issuer_org="The USERTRUST Network",
                    not_before="2018-11-02",
                    not_after="2030-12-31",
                    key_algorithm="ECDSA",
                    key_size=256,
                    curve="P-256",
                    signature_algorithm="ecdsa-with-SHA384",
                    is_ca=True,
                ),
            ],
            chain_source="verified",
            negotiated_protocol="TLSv1.3",
            negotiated_cipher="TLS_AES_128_GCM_SHA256",
        ),
        ssh=SshResult(
            reachable=True,
            port=22,
            banner="SSH-2.0-91c8027f",
            software=None,
            software_version=None,
            os_hint=None,
            kex_algorithms=kex,
            host_key_algorithms=[
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-rsa",
            ],
            ciphers_c2s=[
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-gcm@openssh.com",
                "aes256-ctr",
                "aes192-ctr",
                "aes128-ctr",
            ],
            macs_c2s=[
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512-etm@openssh.com",
                "umac-128-etm@openssh.com",
                "hmac-sha2-256",
                "hmac-sha2-512",
                "umac-128@openssh.com",
            ],
            pq_kex=[k for k in kex if k in constants.SSH_PQ_KEX],
            pq_kex_first=True,
            weak_kex=[],
            weak_host_keys=["ssh-rsa"],
        ),
        http_status=200,
        http_headers={
            "server": "github.com",
            "content-type": "text/html; charset=utf-8",
            "strict-transport-security": "max-age=31536000; includeSubdomains; preload",
        },
        platforms=[platform("github", "GitHub", "hosting", "server: github.com")],
        scanned_at=SCANNED_AT,
        duration_ms=3310,
    )


def endpoint_pq_default_sucuri() -> EndpointResult:
    """Modelled on a live Sucuri-fronted apex host (2026-12-06), renamed to a reserved name:
    Sucuri/Cloudproxy edge, PQ preferred, no legacy TLS."""
    return EndpointResult(
        host="sucuri-edge.example",
        port=443,
        ip="203.0.113.60",
        resolved_ips=["203.0.113.60"],
        tls=modern_tls(kex_status=KexStatus.PQ_DEFAULT, supported={0x11EC}, preferred=0x11EC),
        cert=CertResult(
            trusted=True,
            hostname_match=True,
            chain=[
                cert(
                    0,
                    "CN=sucuri-edge.example",
                    "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US",
                    issuer_org="DigiCert Inc",
                    not_before="2026-05-12",
                    not_after="2027-05-11",
                    key_algorithm="RSA",
                    key_size=2048,
                    curve=None,
                    signature_algorithm="sha256WithRSAEncryption",
                    san_dns=["sucuri-edge.example", "www.sucuri-edge.example"],
                ),
                cert(
                    1,
                    "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US",
                    "CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US",
                    issuer_org="DigiCert Inc",
                    not_before="2021-03-30",
                    not_after="2031-03-29",
                    key_algorithm="RSA",
                    key_size=2048,
                    curve=None,
                    signature_algorithm="sha256WithRSAEncryption",
                    is_ca=True,
                ),
            ],
            chain_source="verified",
            negotiated_protocol="TLSv1.3",
            negotiated_cipher="TLS_AES_256_GCM_SHA384",
        ),
        http_status=200,
        http_headers={
            "server": "Sucuri/Cloudproxy",
            "x-sucuri-id": "18015",
            "content-type": "text/html; charset=UTF-8",
        },
        platforms=[platform("sucuri", "Sucuri", "cdn", "server: Sucuri/Cloudproxy")],
        scanned_at=SCANNED_AT,
        duration_ms=4120,
    )


def endpoint_no_tls13_nginx_ubuntu() -> EndpointResult:
    """Synthetic: TLS 1.2-only nginx on Ubuntu (alert 70 to every TLS 1.3 hello)."""
    return EndpointResult(
        host="legacy-nginx.example.com",
        port=443,
        ip="203.0.113.10",
        resolved_ips=["203.0.113.10"],
        tls=TlsResult(
            reachable=True,
            kex_status=KexStatus.NO_TLS13,
            versions=TlsVersions(tls1_0=False, tls1_1=False, tls1_2=True, tls1_3=False),
            control=alert("control:secp256r1", [0x0017], 70, 40),
            groups=groups(set(), tested=False),
            preference=None,
            realistic=None,
            realistic_status="skipped:no-tls13",
            preferred_group=None,
            preferred_group_name=None,
            legacy_probes=legacy(True, False, False),
        ),
        cert=CertResult(
            trusted=True,
            hostname_match=True,
            chain=[
                cert(
                    0,
                    "CN=legacy-nginx.example.com",
                    "CN=R11,O=Let's Encrypt,C=US",
                    issuer_org="Let's Encrypt",
                    not_before="2026-10-20",
                    not_after="2027-01-18",
                    key_algorithm="RSA",
                    key_size=2048,
                    curve=None,
                    signature_algorithm="sha256WithRSAEncryption",
                    san_dns=["legacy-nginx.example.com"],
                ),
                cert(
                    1,
                    "CN=R11,O=Let's Encrypt,C=US",
                    "CN=ISRG Root X1,O=Internet Security Research Group,C=US",
                    issuer_org="Internet Security Research Group",
                    not_before="2024-03-13",
                    not_after="2027-03-12",
                    key_algorithm="RSA",
                    key_size=2048,
                    curve=None,
                    signature_algorithm="sha256WithRSAEncryption",
                    is_ca=True,
                ),
            ],
            chain_source="verified",
            negotiated_protocol="TLSv1.2",
            negotiated_cipher="ECDHE-RSA-AES128-GCM-SHA256",
        ),
        http_status=200,
        http_headers={"server": "nginx/1.18.0 (Ubuntu)", "content-type": "text/html"},
        platforms=[
            platform("nginx", "nginx", "web_server", "server: nginx/1.18.0 (Ubuntu)", "1.18.0"),
            platform("ubuntu", "Ubuntu", "os", "server: nginx/1.18.0 (Ubuntu)"),
        ],
        scanned_at=SCANNED_AT,
        duration_ms=1880,
    )


def endpoint_apache_openssl30() -> EndpointResult:
    """Synthetic: Apache on Ubuntu 24.04 with OpenSSL 3.0.13 (no ML-KEM groups at all)."""
    server = "Apache/2.4.58 (Ubuntu) OpenSSL/3.0.13"
    return EndpointResult(
        host="apache.example.com",
        port=443,
        ip="203.0.113.20",
        resolved_ips=["203.0.113.20"],
        tls=modern_tls(kex_status=KexStatus.CLASSICAL_ONLY, supported=set(), preferred=0x001D),
        cert=CertResult(
            trusted=True,
            hostname_match=True,
            chain=[
                cert(
                    0,
                    "CN=apache.example.com",
                    "CN=E6,O=Let's Encrypt,C=US",
                    issuer_org="Let's Encrypt",
                    not_before="2026-11-01",
                    not_after="2027-01-30",
                    key_algorithm="ECDSA",
                    key_size=256,
                    curve="P-256",
                    signature_algorithm="ecdsa-with-SHA384",
                    san_dns=["apache.example.com"],
                ),
                cert(
                    1,
                    "CN=E6,O=Let's Encrypt,C=US",
                    "CN=ISRG Root X2,O=Internet Security Research Group,C=US",
                    issuer_org="Internet Security Research Group",
                    not_before="2024-03-13",
                    not_after="2027-03-12",
                    key_algorithm="ECDSA",
                    key_size=384,
                    curve="P-384",
                    signature_algorithm="ecdsa-with-SHA384",
                    is_ca=True,
                ),
            ],
            chain_source="verified",
            negotiated_protocol="TLSv1.3",
            negotiated_cipher="TLS_AES_256_GCM_SHA384",
        ),
        http_status=200,
        http_headers={"server": server, "content-type": "text/html; charset=UTF-8"},
        platforms=[
            platform("apache", "Apache httpd", "web_server", f"server: {server}", "2.4.58"),
            platform("openssl", "OpenSSL", "tls_library", f"server: {server}", "3.0.13"),
            platform("ubuntu", "Ubuntu", "os", f"server: {server}"),
        ],
        scanned_at=SCANNED_AT,
        duration_ms=2260,
    )


def endpoint_pq_not_preferred_iis() -> EndpointResult:
    """Synthetic: IIS that supports X25519MLKEM768 but picks x25519 for a modern client."""
    return EndpointResult(
        host="iis.example.com",
        port=443,
        ip="203.0.113.30",
        resolved_ips=["203.0.113.30"],
        tls=modern_tls(
            kex_status=KexStatus.PQ_SUPPORTED_NOT_PREFERRED, supported={0x11EC}, preferred=0x001D
        ),
        cert=CertResult(
            trusted=True,
            hostname_match=True,
            chain=[
                cert(
                    0,
                    "CN=iis.example.com",
                    "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US",
                    issuer_org="DigiCert Inc",
                    not_before="2026-08-01",
                    not_after="2027-08-01",
                    key_algorithm="RSA",
                    key_size=2048,
                    curve=None,
                    signature_algorithm="sha256WithRSAEncryption",
                    san_dns=["iis.example.com"],
                ),
                cert(
                    1,
                    "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US",
                    "CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US",
                    issuer_org="DigiCert Inc",
                    not_before="2021-03-30",
                    not_after="2031-03-29",
                    key_algorithm="RSA",
                    key_size=2048,
                    curve=None,
                    signature_algorithm="sha256WithRSAEncryption",
                    is_ca=True,
                ),
            ],
            chain_source="verified",
            negotiated_protocol="TLSv1.3",
            negotiated_cipher="TLS_AES_256_GCM_SHA384",
        ),
        http_status=200,
        http_headers={"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET"},
        platforms=[
            platform("iis", "Microsoft IIS", "web_server", "server: Microsoft-IIS/10.0", "10.0"),
            platform(
                "windows",
                "Windows Server",
                "os",
                "server: Microsoft-IIS/10.0",
                confidence=Confidence.MEDIUM,
            ),
        ],
        scanned_at=SCANNED_AT,
        duration_ms=2510,
    )


def endpoint_weak_cert() -> EndpointResult:
    """Synthetic: PQ key exchange is fine, but the leaf is RSA-1024 signed with SHA-1."""
    return EndpointResult(
        host="weakcert.example.com",
        port=443,
        ip="203.0.113.40",
        resolved_ips=["203.0.113.40"],
        tls=modern_tls(kex_status=KexStatus.PQ_DEFAULT, supported={0x11EC}, preferred=0x11EC),
        cert=CertResult(
            trusted=False,
            hostname_match=None,
            verify_error=(
                "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
                "unable to get local issuer certificate"
            ),
            chain=[
                cert(
                    0,
                    "CN=weakcert.example.com",
                    "CN=Acme Legacy Internal CA,O=Acme Corp",
                    issuer_org="Acme Corp",
                    not_before="2026-06-01",
                    not_after="2027-06-01",
                    key_algorithm="RSA",
                    key_size=1024,
                    curve=None,
                    signature_algorithm="sha1WithRSAEncryption",
                    san_dns=["weakcert.example.com"],
                ),
                cert(
                    1,
                    "CN=Acme Legacy Internal CA,O=Acme Corp",
                    "CN=Acme Legacy Internal CA,O=Acme Corp",
                    issuer_org="Acme Corp",
                    not_before="2020-01-01",
                    not_after="2030-01-01",
                    key_algorithm="RSA",
                    key_size=2048,
                    curve=None,
                    signature_algorithm="sha256WithRSAEncryption",
                    is_ca=True,
                    self_signed=True,
                ),
            ],
            chain_source="unverified",
            negotiated_protocol="TLSv1.3",
            negotiated_cipher="TLS_AES_256_GCM_SHA384",
        ),
        http_status=200,
        http_headers={"server": "nginx/1.27.4"},
        platforms=[platform("nginx", "nginx", "web_server", "server: nginx/1.27.4", "1.27.4")],
        scanned_at=SCANNED_AT,
        duration_ms=2050,
    )


def endpoint_inconclusive() -> EndpointResult:
    """Synthetic: TCP connects but nothing answers our ClientHellos (middlebox drops them)."""
    timeout = ProbeResult(
        name="control:secp256r1",
        outcome=ProbeOutcome.TIMEOUT,
        offered_groups=[0x0017],
        key_share_groups=[],
        attempts=2,
        elapsed_ms=6000,
        detail="no response within 6.0 s",
    )
    return EndpointResult(
        host="inconclusive.example.com",
        port=443,
        ip="203.0.113.50",
        resolved_ips=["203.0.113.50"],
        tls=TlsResult(
            reachable=True,
            kex_status=KexStatus.INCONCLUSIVE,
            versions=TlsVersions(),
            control=timeout,
            groups=groups(set(), tested=False),
            realistic_status="skipped:no-tls13",
            errors=[
                "control probes got no response (x25519, secp256r1); "
                "a firewall or middlebox may be dropping unfamiliar ClientHellos"
            ],
        ),
        cert=CertResult(chain_source="leaf_only", error="timed out after 6.0 s"),
        http_status=None,
        http_headers={},
        platforms=[],
        scanned_at=SCANNED_AT,
        duration_ms=26400,
    )


# --------------------------------------------------------------------------- code
CODE_TARGET = "acme-payments"


def _finding(
    rule_id: str,
    title: str,
    *,
    category: Category,
    severity: Severity,
    confidence: Confidence,
    context: Context,
    path: str,
    line: int,
    algorithm: str | None,
    message: str,
    evidence: dict[str, str],
    snippet: str | None,
    remediation_ids: list[str],
    evidence_key: str = "",
) -> Finding:
    return Finding(
        id=make_finding_id(rule_id, CODE_TARGET, path, line, evidence_key),
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        context=context,
        target=CODE_TARGET,
        location=Location(path=path, line=line),
        algorithm=algorithm,
        message=message,
        evidence=evidence,
        snippet=snippet,
        remediation_ids=remediation_ids,
    )


def code_result_mixed() -> CodeScanResult:
    """Synthetic repo: committed RSA-1024 key, JWT RS256, nginx pinned curves, old pyca."""
    key_fp = _fp("key", "deploy/certs/server.key")
    findings = [
        _finding(
            "KEY-PRIVATE-COMMITTED",
            "Private key committed to the repository",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            context=Context.PROD,
            path="deploy/certs/server.key",
            line=1,
            algorithm="RSA",
            message="An unencrypted private key is stored in the repository. Anyone with read "
            "access can impersonate this service. Remove it, rotate the key and rewrite history.",
            evidence={"label": "RSA PRIVATE KEY", "fingerprint_sha256": key_fp},
            snippet=None,
            remediation_ids=["code.private_key_committed"],
            evidence_key=key_fp,
        ),
        _finding(
            "KEY-WEAK",
            "Weak key: RSA-1024",
            category=Category.WEAK,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            context=Context.PROD,
            path="deploy/certs/server.key",
            line=1,
            algorithm="RSA",
            message="RSA-1024 is too small to be safe even today. Use at least 2048 bits now, "
            "then plan the move to ML-KEM/ML-DSA.",
            evidence={"key_size": "1024", "fingerprint_sha256": key_fp},
            snippet=None,
            remediation_ids=["code.rsa_min_size"],
            evidence_key=key_fp,
        ),
        _finding(
            "PY-JWT-RS256",
            "JWT signed with RS256",
            category=Category.QV_SIG,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            context=Context.PROD,
            path="app/auth/tokens.py",
            line=42,
            algorithm="RSA",
            message="RS256 tokens rely on RSA signatures, which a future quantum computer can "
            "forge. Make the algorithm configurable so you can move to ML-DSA later.",
            evidence={"jwt_alg": "RS256"},
            snippet='token = jwt.encode(claims, PRIVATE_KEY, algorithm="RS256")',
            remediation_ids=["code.jwt.alg_agility"],
        ),
        _finding(
            "CFG-NGINX-CURVE-NO-PQ",
            "nginx pins a classical-only key-exchange list",
            category=Category.QV_KEX,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            context=Context.CONFIG,
            path="deploy/nginx/site.conf",
            line=14,
            algorithm="X25519",
            message="This line replaces OpenSSL's default group list and removes hybrid "
            "post-quantum key exchange, even on OpenSSL 3.5+.",
            evidence={"directive": "ssl_ecdh_curve", "value": "X25519:prime256v1:secp384r1"},
            snippet="ssl_ecdh_curve X25519:prime256v1:secp384r1;",
            remediation_ids=["nginx.hybrid", "openssl.upgrade_35"],
        ),
        _finding(
            "DEP-QV",
            "Dependency provides quantum-vulnerable algorithms: cryptography",
            category=Category.QV_UNK,
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            context=Context.MANIFEST,
            path="requirements.txt",
            line=3,
            algorithm="RSA",
            message="This project depends on a library that offers RSA and elliptic-curve "
            "algorithms. Check how it is used before the 2030 deadlines.",
            evidence={"package": "cryptography", "version": "46.0.3", "ecosystem": "pypi"},
            snippet="cryptography==46.0.3",
            remediation_ids=["code.python.pyca_pq"],
        ),
        _finding(
            "DEP-PYCA-PRE-PQ",
            "cryptography older than 47 (no ML-KEM / ML-DSA)",
            category=Category.HYGIENE,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            context=Context.MANIFEST,
            path="requirements.txt",
            line=3,
            algorithm=None,
            message="cryptography 47 and later include ML-KEM and ML-DSA. Upgrade before you "
            "start post-quantum work.",
            evidence={"package": "cryptography", "version": "46.0.3"},
            snippet="cryptography==46.0.3",
            remediation_ids=["code.python.pyca_pq"],
        ),
        _finding(
            "PY-RSA-KEYGEN",
            "RSA key generation (pyca/cryptography)",
            category=Category.WEAK,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            context=Context.TEST,
            path="tests/test_signing.py",
            line=12,
            algorithm="RSA",
            message="RSA-1024 is too small to be safe even today. Use at least 2048 bits now, "
            "then plan the move to ML-KEM/ML-DSA.",
            evidence={"key_size": "1024"},
            snippet="key = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
            remediation_ids=["code.python.pyca_pq", "code.rsa_min_size"],
        ),
    ]
    return CodeScanResult(
        root_label=CODE_TARGET,
        stats=CodeStats(
            files_seen=64,
            files_scanned=31,
            files_skipped={"prose": 14, "binary": 4, "no_keyword": 15},
            bytes_scanned=184320,
            languages={"python": 27, "config": 2, "manifest": 2},
            duration_ms=412,
        ),
        findings=findings,
        key_material=[
            KeyMaterial(
                path="deploy/certs/server.key",
                line=1,
                kind="private_key",
                label="RSA PRIVATE KEY",
                algorithm="RSA",
                key_size=1024,
                encrypted=False,
                fingerprint_sha256=key_fp,
            )
        ],
        manifests=["requirements.txt"],
    )


# --------------------------------------------------------------------------- registry
GOLDENS = {
    "endpoint_pq_default_legacy": endpoint_pq_default_legacy,
    "endpoint_classical_ssh_pq": endpoint_classical_ssh_pq,
    "endpoint_pq_default_sucuri": endpoint_pq_default_sucuri,
    "endpoint_no_tls13_nginx_ubuntu": endpoint_no_tls13_nginx_ubuntu,
    "endpoint_apache_openssl30": endpoint_apache_openssl30,
    "endpoint_pq_not_preferred_iis": endpoint_pq_not_preferred_iis,
    "endpoint_weak_cert": endpoint_weak_cert,
    "endpoint_inconclusive": endpoint_inconclusive,
    "code_result_mixed": code_result_mixed,
}

# Expected outcomes under rubric v1 (PLAN.md §6). Workstreams C and D assert against these.
EXPECTED: dict[str, dict[str, object]] = {
    "endpoint_pq_default_legacy": {
        "modelled_on": "google.com",
        "kex_status": "pq_default",
        "base": "A",
        "caps": ["CAP-LEGACY-TLS"],
        "grade": "B",
    },
    "endpoint_classical_ssh_pq": {
        "modelled_on": "github.com (+22)",
        "kex_status": "classical_only",
        "base": "D",
        "caps": [],
        "grade": "D",
    },
    "endpoint_pq_default_sucuri": {
        "modelled_on": "a live Sucuri-fronted apex host (renamed)",
        "kex_status": "pq_default",
        "base": "A",
        "caps": [],
        "grade": "A",
    },
    "endpoint_no_tls13_nginx_ubuntu": {
        "modelled_on": "synthetic",
        "kex_status": "no_tls13",
        "base": "F",
        "caps": [],
        "grade": "F",
    },
    "endpoint_apache_openssl30": {
        "modelled_on": "synthetic",
        "kex_status": "classical_only",
        "base": "D",
        "caps": [],
        "grade": "D",
        "remediation_TLS-KEX-CLASSICAL": ["apache.hybrid", "openssl.upgrade_35", "distro.ubuntu"],
    },
    "endpoint_pq_not_preferred_iis": {
        "modelled_on": "synthetic",
        "kex_status": "pq_supported_not_preferred",
        "base": "B",
        "caps": [],
        "grade": "B",
    },
    "endpoint_weak_cert": {
        "modelled_on": "synthetic",
        "kex_status": "pq_default",
        "base": "A",
        "caps": ["CAP-CERT-INVALID", "CAP-CERT-BROKEN"],
        "grade": "F",
    },
    "endpoint_inconclusive": {
        "modelled_on": "synthetic",
        "kex_status": "inconclusive",
        "base": "",
        "caps": [],
        "grade": "?",
    },
    "code_result_mixed": {"modelled_on": "synthetic", "code_grade": "F"},
}


def _toml_value(value: object) -> str:
    if isinstance(value, str):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise TypeError(type(value))


def render_expected() -> str:
    lines = [
        "# Expected outcomes for the golden files (rubric v1, PLAN.md §6).",
        "# Generated by tools/make_golden.py; do not edit by hand.",
        "# `base` is empty for not-graded endpoints. Grades: A B C D F, or ? (not graded).",
        "",
    ]
    for name, fields in EXPECTED.items():
        lines.append(f"[{name}]")
        for key, value in fields.items():
            toml_key = key if key.replace("_", "").isalnum() else f'"{key}"'
            lines.append(f"{toml_key} = {_toml_value(value)}")
        lines.append("")
    return "\n".join(lines)


def build_all() -> dict[str, str]:
    """File name -> exact file content."""
    files = {f"{name}.json": dumps(factory()) + "\n" for name, factory in GOLDENS.items()}
    files["EXPECTED.toml"] = render_expected()
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare instead of writing")
    parser.add_argument("--out", type=Path, default=GOLDEN_DIR)
    args = parser.parse_args(argv)
    files = build_all()
    if args.check:
        stale = [
            name
            for name, content in files.items()
            if not (args.out / name).is_file()
            or (args.out / name).read_text(encoding="utf-8") != content
        ]
        for name in stale:
            print(f"stale: {args.out / name}", file=sys.stderr)
        return 1 if stale else 0
    args.out.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (args.out / name).write_text(content, encoding="utf-8")
        print(f"wrote {args.out / name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
