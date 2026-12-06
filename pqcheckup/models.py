"""Frozen shared data model (IMPLEMENTATION_PLAN.md §3.1).

Coordinator-owned. Builders must not edit this file; send change requests to the coordinator
(IMPLEMENTATION_PLAN.md §10.3).

Conventions
-----------
* Every ``list``/``dict`` field defaults to empty; every ``X | None`` field defaults to ``None``.
* Timestamps are ISO-8601 UTC strings ending in ``Z`` (use :func:`utc_timestamp`).
* TLS group codes are ints (``0x11EC``), never strings.
* Large records are **keyword-only** (``kw_only=True``) so the field order of the plan is kept
  exactly while required fields stay required. Small value types (``TargetSpec``,
  ``ResolvedTarget``, ``Location``, ``GradeCap``, ``TopAction``, ``ToolInfo``) are positional.
* Nothing in this module may ever hold private-key bytes or raw client IPs.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from pqcheckup import constants

ProgressFn = Callable[[str], None]


# --------------------------------------------------------------------------- enums
class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Category(StrEnum):
    QV_KEX = "QV-KEX"
    QV_SIG = "QV-SIG"
    QV_UNK = "QV-UNK"
    WEAK = "WEAK"
    PQ = "PQ"
    SYM = "SYM"
    SECRET = "SECRET"  # noqa: S105 - category name, not a credential
    HYGIENE = "HYGIENE"


class Context(StrEnum):
    ENDPOINT = "endpoint"
    PROD = "prod"
    CONFIG = "config"
    MANIFEST = "manifest"
    TEST = "test"
    EXAMPLE = "example"
    DOCS = "docs"
    VENDORED = "vendored"
    GENERATED = "generated"
    MINIFIED = "minified"


class IpPolicy(StrEnum):
    ANY = "any"
    PUBLIC_ONLY = "public_only"


class ProbeOutcome(StrEnum):
    HRR = "hrr"
    SERVER_HELLO = "server_hello"
    ALERT = "alert"
    CLOSED = "closed"
    RESET = "reset"
    TIMEOUT = "timeout"
    MALFORMED = "malformed"
    ERROR = "error"
    SKIPPED = "skipped"


class GroupSupport(StrEnum):
    SUPPORTED = "supported"
    NOT_SUPPORTED = "not_supported"
    INCONCLUSIVE = "inconclusive"
    NOT_TESTED = "not_tested"


class KexStatus(StrEnum):
    PQ_DEFAULT = "pq_default"
    PQ_SUPPORTED_NOT_PREFERRED = "pq_supported_not_preferred"
    PQ_OBSOLETE_ONLY = "pq_obsolete_only"
    CLASSICAL_ONLY = "classical_only"
    NO_TLS13 = "no_tls13"
    INCONCLUSIVE = "inconclusive"
    UNREACHABLE = "unreachable"


class Grade(StrEnum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"
    NOT_GRADED = "?"


# --------------------------------------------------------------------------- targets
@dataclass(frozen=True)
class TargetSpec:
    """host = IDNA ASCII lower-case (or an IP literal, CLI only)."""

    host: str
    port: int = 443


@dataclass(frozen=True)
class ResolvedTarget:
    """``ip`` is the ONE pinned address used for every connection of a scan."""

    host: str
    ip: str
    port: int
    all_ips: tuple[str, ...] = ()


# --------------------------------------------------------------------------- TLS
@dataclass(kw_only=True)
class ProbeResult:
    name: str  # e.g. "control:x25519", "version:tls1.2", "group:0x11ec", "preference", "realistic"
    outcome: ProbeOutcome
    offered_groups: list[int] = field(default_factory=list)
    key_share_groups: list[int] = field(default_factory=list)
    alert: int | None = None
    is_hrr: bool = False
    selected_version: int | None = None
    selected_group: int | None = None
    server_share_len: int | None = None
    cipher_suite: int | None = None
    downgrade_sentinel: bool = False
    attempts: int = 1
    elapsed_ms: int = 0
    detail: str = ""


@dataclass(kw_only=True)
class GroupResult:
    code: int
    name: str
    kind: str  # pq_standard | pq_obsolete | pq_draft | classical
    support: GroupSupport
    probe: ProbeResult | None = None


@dataclass(kw_only=True)
class TlsVersions:
    """``None`` = inconclusive / not tested."""

    tls1_0: bool | None = None
    tls1_1: bool | None = None
    tls1_2: bool | None = None
    tls1_3: bool | None = None


@dataclass(kw_only=True)
class TlsResult:
    reachable: bool
    kex_status: KexStatus
    versions: TlsVersions = field(default_factory=TlsVersions)
    control: ProbeResult | None = None
    groups: list[GroupResult] = field(default_factory=list)
    preference: ProbeResult | None = None
    realistic: ProbeResult | None = None
    # ok | failed | skipped:mlkem-unavailable | skipped:disabled | skipped:no-tls13 | skipped:budget
    realistic_status: str
    preferred_group: int | None = None
    preferred_group_name: str | None = None
    legacy_probes: list[ProbeResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass(kw_only=True)
class Http3Result:
    """HTTP/3 (QUIC v1) key-exchange test. Run only when ``alt-svc`` offers ``h3``.

    Informational: the grade always comes from the TCP result (PLAN §6), because APIs, apps and
    networks that block UDP use TCP. ``tested`` is True when the QUIC server gave a clear TLS
    answer. ``kex_status`` is ``None`` when no probe was sent (for example HTTP/3 is offered on
    another host or a port we do not test); otherwise it is one of ``pq_default``,
    ``pq_supported_not_preferred``, ``classical_only``, ``inconclusive`` or ``unreachable``.
    ``preferred_group`` is the server's pick when offered X25519MLKEM768 and x25519;
    ``pq_groups`` lists every post-quantum group the server named.
    """

    port: int
    tested: bool = False
    kex_status: KexStatus | None = None
    preferred_group: int | None = None
    preferred_group_name: str | None = None
    pq_groups: list[int] = field(default_factory=list)
    probes: list[ProbeResult] = field(default_factory=list)  # names "h3:preference", "h3:pq"
    error: str | None = None


# --------------------------------------------------------------------------- certificates
@dataclass(kw_only=True)
class CertInfo:
    position: int  # 0 = leaf
    subject: str
    issuer: str
    issuer_org: str | None = None
    serial_hex: str
    not_before: str
    not_after: str
    lifetime_days: int
    days_remaining: int
    key_algorithm: str  # ∈ constants.ALGORITHM_IDS (EC keys reported as "ECDSA")
    key_size: int | None = None
    curve: str | None = None
    key_oid: str
    signature_algorithm: str
    signature_oid: str
    signature_hash: str | None = None
    sha256_fingerprint: str
    spki_sha256: str
    is_ca: bool
    self_signed: bool
    san_dns: list[str] = field(default_factory=list)


@dataclass(kw_only=True)
class CertResult:
    trusted: bool | None = None
    hostname_match: bool | None = None
    verify_error: str | None = None
    chain: list[CertInfo] = field(default_factory=list)
    chain_source: str  # verified | unverified | leaf_only
    negotiated_protocol: str | None = None
    negotiated_cipher: str | None = None
    error: str | None = None


# --------------------------------------------------------------------------- SSH
@dataclass(kw_only=True)
class SshResult:
    reachable: bool
    port: int
    banner: str | None = None
    software: str | None = None
    software_version: str | None = None
    os_hint: str | None = None
    kex_algorithms: list[str] = field(default_factory=list)
    host_key_algorithms: list[str] = field(default_factory=list)
    ciphers_c2s: list[str] = field(default_factory=list)
    macs_c2s: list[str] = field(default_factory=list)
    pq_kex: list[str] = field(default_factory=list)
    pq_kex_first: bool = False
    weak_kex: list[str] = field(default_factory=list)
    weak_host_keys: list[str] = field(default_factory=list)
    error: str | None = None


# --------------------------------------------------------------------------- endpoint
@dataclass(kw_only=True)
class PlatformMatch:
    key: str  # ∈ constants.PLATFORM_KEYS
    name: str
    layer: str  # ∈ constants.PLATFORM_LAYERS
    version: str | None = None
    evidence: str
    confidence: Confidence


@dataclass(kw_only=True)
class EndpointResult:
    host: str
    port: int
    ip: str | None = None
    resolved_ips: list[str] = field(default_factory=list)
    tls: TlsResult | None = None
    cert: CertResult | None = None
    ssh: SshResult | None = None
    http3: Http3Result | None = None  # None when HTTP/3 is not offered or the probe is off
    http_status: int | None = None
    http_headers: dict[str, str] = field(default_factory=dict)  # lower-case names, ≤40, values ≤256
    platforms: list[PlatformMatch] = field(default_factory=list)
    scanned_at: str
    duration_ms: int
    error: str | None = None


# --------------------------------------------------------------------------- findings
@dataclass(frozen=True)
class Location:
    path: str  # POSIX path relative to the scan root; never absolute in web mode
    line: int | None = None
    column: int | None = None
    end_line: int | None = None


@dataclass(kw_only=True)
class Finding:
    """``id`` = :func:`make_finding_id`; ``target`` = "host:port" or the code root label."""

    id: str
    rule_id: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    context: Context
    target: str
    location: Location | None = None
    algorithm: str | None = None  # ∈ constants.ALGORITHM_IDS
    message: str
    evidence: dict[str, str] = field(default_factory=dict)
    snippet: str | None = None
    remediation_ids: list[str] = field(default_factory=list)
    deadline_ids: list[str] = field(default_factory=list)
    risk_score: int = 0
    urgent: bool = False
    tags: list[str] = field(default_factory=list)


@dataclass(kw_only=True)
class KeyMaterial:
    """Metadata about key material found in code. NEVER holds key bytes."""

    path: str
    line: int | None = None
    # private_key | public_key | certificate | csr | keystore | ssh_private_key | ssh_public_key
    # | pgp_private_key
    kind: str
    label: str
    algorithm: str | None = None
    key_size: int | None = None
    curve: str | None = None
    encrypted: bool | None = None
    fingerprint_sha256: str | None = None
    not_after: str | None = None


@dataclass(kw_only=True)
class CodeStats:
    files_seen: int = 0
    files_scanned: int = 0
    files_skipped: dict[str, int] = field(default_factory=dict)
    bytes_scanned: int = 0
    languages: dict[str, int] = field(default_factory=dict)
    duration_ms: int = 0
    truncated: bool = False


@dataclass(kw_only=True)
class CodeScanResult:
    root_label: str
    stats: CodeStats = field(default_factory=CodeStats)
    findings: list[Finding] = field(default_factory=list)
    key_material: list[KeyMaterial] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    skipped_entries: list[str] = field(default_factory=list)  # "path: reason", ≤200
    errors: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- options
@dataclass(frozen=True, kw_only=True)
class ScanOptions:
    tls_port: int = 443
    ssh: bool = False
    ssh_port: int = 22
    timeout_s: float = 6.0
    endpoint_budget_s: float = 45.0
    max_parallel: int = 4
    ip_policy: IpPolicy = IpPolicy.ANY
    realistic_probe: bool = True
    http3_probe: bool = True
    ca_file: str | None = None
    user_agent: str = constants.DEFAULT_USER_AGENT
    ssh_ident: str = constants.DEFAULT_SSH_IDENT
    shelf_life_years: float | None = None
    horizon_year: int = 2030
    frameworks: tuple[str, ...] = ("all",)
    include_snippets: bool = True
    code_exclude: tuple[str, ...] = ()
    code_deadline_s: float | None = None


# --------------------------------------------------------------------------- grading/report
@dataclass
class GradeCap:
    id: str
    grade: Grade
    reason: str


@dataclass(kw_only=True)
class GradeResult:
    grade: Grade
    base: Grade | None = None
    caps: list[GradeCap] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


@dataclass
class TopAction:
    remediation_id: str
    title: str
    finding_count: int
    max_risk: int


@dataclass(kw_only=True)
class Summary:
    overall_grade: Grade
    headline: str
    top_actions: list[TopAction] = field(default_factory=list)
    domain_grades: dict[str, GradeResult] = field(default_factory=dict)  # key "host:port"
    code_grade: GradeResult | None = None
    counts: dict[str, int] = field(default_factory=dict)  # severity -> count


@dataclass(kw_only=True)
class DeadlineView:
    id: str
    framework: str
    jurisdiction: str
    title: str
    date: str  # ISO date YYYY-MM-DD
    date_text: str
    days_remaining: int
    requirement: str
    applies_to: str
    verification: str  # primary | secondary
    label: str  # "" | "reported"
    sources: list[dict[str, str]] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)


@dataclass(kw_only=True)
class RemediationView:
    id: str
    title: str
    platforms: list[str] = field(default_factory=list)
    verification: str  # V | S
    effort: str  # config | provider | upgrade | replace
    steps: list[str] = field(default_factory=list)
    config: str | None = None
    config_lang: str | None = None
    config_verification: str | None = None
    verify: list[str] = field(default_factory=list)
    pitfalls: list[str] = field(default_factory=list)
    sources: list[dict[str, str]] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    reviewed: str  # ISO date


@dataclass
class ToolInfo:
    name: str
    version: str
    knowledge_reviewed: str


@dataclass(kw_only=True)
class Report:
    report_schema_version: str
    tool: ToolInfo
    scan_id: str
    generated_at: str
    options: ScanOptions
    summary: Summary
    endpoints: list[EndpointResult] = field(default_factory=list)
    code: CodeScanResult | None = None
    findings: list[Finding] = field(default_factory=list)
    deadlines: list[DeadlineView] = field(default_factory=list)
    remediations: list[RemediationView] = field(default_factory=list)
    methodology: dict[str, object] = field(default_factory=dict)


# --------------------------------------------------------------------------- helpers
def make_finding_id(
    rule_id: str,
    target: str,
    path: str | None = None,
    line: int | None = None,
    evidence_key: str = "",
) -> str:
    """Stable finding id: ``sha256(f"{rule_id}|{target}|{path}|{line}|{evidence_key}")[:16]``.

    ``path``/``line`` are rendered as "" when absent. Every producer (A, B, C) must use this.
    """
    raw = f"{rule_id}|{target}|{path or ''}|{'' if line is None else line}|{evidence_key}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def utc_timestamp(when: datetime | None = None) -> str:
    """ISO-8601 UTC with a trailing ``Z`` and whole seconds, e.g. ``2026-12-06T12:00:00Z``."""
    when = datetime.now(UTC) if when is None else when
    if when.tzinfo is None:
        raise ValueError("naive datetime; pass an aware datetime in UTC")
    return when.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def group_name(code: int) -> str:
    """Human name for a TLS group code (``0x11ec`` style hex for unknown codes)."""
    entry = constants.TLS_GROUPS.get(code)
    return entry[0] if entry else f"0x{code:04x}"


def group_kind(code: int) -> str:
    """``classical`` | ``pq_standard`` | ``pq_draft`` | ``pq_obsolete`` | ``unknown``."""
    entry = constants.TLS_GROUPS.get(code)
    return entry[1] if entry else "unknown"
