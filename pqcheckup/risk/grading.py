"""PQ Readiness Grade (PLAN.md §6, IMPLEMENTATION_PLAN.md §7.4). Owner: workstream C.

``RUBRIC_*`` are the single source of truth rendered by the HTML report and the web ``/about``
page; ``BASE`` and ``CAPS`` (used by the grading code) are derived from them.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from pqcheckup.constants import GRADE_ORDER
from pqcheckup.models import (
    Category,
    Confidence,
    Context,
    EndpointResult,
    Finding,
    Grade,
    GradeCap,
    GradeResult,
    KexStatus,
    Severity,
)
from pqcheckup.report import copy

__all__ = [
    "BASE",
    "CAPS",
    "CODE_CONTEXTS",
    "RUBRIC_BASE",
    "RUBRIC_CAPS",
    "RUBRIC_CODE",
    "grade_code",
    "grade_endpoint",
    "overall_grade",
    "worst",
]

RUBRIC_BASE: list[dict[str, str]] = [
    {
        "status": KexStatus.PQ_DEFAULT.value,
        "meaning": (
            "A client offering X25519MLKEM768 and x25519 gets a standard post-quantum group "
            "(0x11EC, 0x11EB, 0x11ED or 0x0200-0x0202)."
        ),
        "grade": "A",
    },
    {
        "status": KexStatus.PQ_SUPPORTED_NOT_PREFERRED.value,
        "meaning": (
            "A standard post-quantum group is supported, but the server picks a classical one "
            "(or its preference is unknown)."
        ),
        "grade": "B",
    },
    {
        "status": KexStatus.PQ_OBSOLETE_ONLY.value,
        "meaning": "Only pre-standard Kyber (0x6399 or 0x639A) is supported.",
        "grade": "C",
    },
    {
        "status": KexStatus.CLASSICAL_ONLY.value,
        "meaning": "TLS 1.3 works, but no post-quantum group is supported.",
        "grade": "D",
    },
    {
        "status": KexStatus.NO_TLS13.value,
        "meaning": (
            "No TLS 1.3. Hybrid post-quantum key exchange is defined only for TLS 1.3 (RFC 10024)."
        ),
        "grade": "F",
    },
    {
        "status": f"{KexStatus.INCONCLUSIVE.value} / {KexStatus.UNREACHABLE.value}",
        "meaning": (
            "The control test failed, or post-quantum tests ended in a reset or timeout after "
            "a retry. The reason is shown."
        ),
        "grade": "?",
    },
]

RUBRIC_CAPS: list[dict[str, str]] = [
    {
        "id": "CAP-LEGACY-TLS",
        "trigger": "TLS 1.0 or 1.1 accepted.",
        "max_grade": "B",
        "rules": "TLS-LEGACY-VERSION",
    },
    {
        "id": "CAP-LARGE-HELLO",
        "trigger": (
            "The realistic post-quantum hello failed twice while the control succeeded "
            "(only when that test ran)."
        ),
        "max_grade": "C",
        "rules": "TLS-PQ-LARGE-HELLO-FAIL",
    },
    {
        "id": "CAP-CERT-INVALID",
        "trigger": (
            "Leaf certificate expired or not yet valid, chain untrusted, or hostname mismatch."
        ),
        "max_grade": "C",
        "rules": "CERT-EXPIRED,CERT-NOT-YET-VALID,CERT-UNTRUSTED,CERT-NAME-MISMATCH",
    },
    {
        "id": "CAP-SSH-NO-PQ",
        "trigger": ("SSH scanned and reachable, but no mlkem* or sntrup761* key exchange offered."),
        "max_grade": "C",
        "rules": "SSH-KEX-CLASSICAL",
    },
    {
        "id": "CAP-SSH-WEAK",
        "trigger": (
            "SSH offers diffie-hellman-group1-sha1, diffie-hellman-group-exchange-sha1 or "
            "rsa1024-sha1, or an ssh-dss host key."
        ),
        "max_grade": "D",
        "rules": "SSH-KEX-WEAK,SSH-HOSTKEY-DSS",
    },
    {
        "id": "CAP-CERT-BROKEN",
        "trigger": (
            "A non-root certificate in the chain uses RSA under 2048 bits or DSA, or is signed "
            "with MD5 or SHA-1."
        ),
        "max_grade": "F",
        "rules": "CERT-WEAK",
    },
]

RUBRIC_CODE: list[dict[str, str]] = [
    {
        "condition": "Any critical finding at medium or high confidence.",
        "examples": (
            "Committed private key, RSA under 2048, DES/3DES/RC4, MD5/SHA-1 signatures, "
            "JWT none, TLS 1.0 or SSLv3 enabled, ssh-dss."
        ),
        "grade": "F",
    },
    {
        "condition": "Any high finding at high confidence.",
        "examples": (
            "RSA encryption, DH/ECDH/X25519 key agreement, pinned classical TLS or SSH group "
            "lists, AWS TLS policy without -PQ-."
        ),
        "grade": "D",
    },
    {
        "condition": (
            "Any high finding at medium confidence, or any medium finding at high confidence."
        ),
        "examples": "Signatures such as JWT RS256/ES256, ECDSA.",
        "grade": "C",
    },
    {
        "condition": "Any other quantum-vulnerable or weak finding.",
        "examples": "Manifest-only or low-confidence findings.",
        "grade": "B",
    },
    {
        "condition": "None of the above.",
        "examples": "No quantum-vulnerable cryptography found in the files we could read.",
        "grade": "A",
    },
]

BASE: dict[str, Grade] = {
    row["status"]: Grade(row["grade"]) for row in RUBRIC_BASE if row["grade"] != "?"
}
CAPS: list[tuple[str, frozenset[str], Grade]] = [
    (row["id"], frozenset(row["rules"].split(",")), Grade(row["max_grade"])) for row in RUBRIC_CAPS
]
CODE_CONTEXTS = frozenset({Context.PROD, Context.CONFIG, Context.MANIFEST})
_CODE_IGNORED = frozenset({Category.PQ, Category.SYM})
_COUNTED_CATEGORIES = frozenset(
    {Category.QV_KEX, Category.QV_SIG, Category.QV_UNK, Category.WEAK, Category.SECRET}
)


def worst(grades: Iterable[Grade]) -> Grade:
    return max(grades, key=lambda g: GRADE_ORDER.index(g))


def grade_endpoint(ep: EndpointResult, findings: Sequence[Finding]) -> GradeResult:
    """Base grade from ``ep.tls.kex_status`` then caps from this endpoint's findings."""
    status = ep.tls.kex_status if ep.tls else KexStatus.UNREACHABLE
    if status not in BASE:
        return GradeResult(
            grade=Grade.NOT_GRADED,
            base=None,
            caps=[],
            reasons=[copy.not_graded_reason(status, ep)],
        )
    target = f"{ep.host}:{ep.port}"
    ids = {f.rule_id for f in findings if f.target == target}
    caps = [GradeCap(cid, g, copy.cap_reason(cid)) for cid, trig, g in CAPS if ids & trig]
    base = BASE[status]
    return GradeResult(
        grade=worst([base, *(c.grade for c in caps)]),
        base=base,
        caps=caps,
        reasons=copy.grade_reasons(status, caps),
    )


def grade_code(findings: Sequence[Finding]) -> GradeResult:
    """Code grade from prod/config/manifest findings only (PLAN §6.2)."""
    counted = [
        f for f in findings if f.context in CODE_CONTEXTS and f.category not in _CODE_IGNORED
    ]

    def any_of(sev: Severity, confs: set[Confidence]) -> bool:
        return any(f.severity == sev and f.confidence in confs for f in counted)

    hi, med = Confidence.HIGH, Confidence.MEDIUM
    if any_of(Severity.CRITICAL, {hi, med}):
        grade, row = Grade.F, 0
    elif any_of(Severity.HIGH, {hi}):
        grade, row = Grade.D, 1
    elif any_of(Severity.HIGH, {med}) or any_of(Severity.MEDIUM, {hi}):
        grade, row = Grade.C, 2
    elif any(f.category in _COUNTED_CATEGORIES for f in counted):
        grade, row = Grade.B, 3
    else:
        grade, row = Grade.A, 4
    reason = f"Code grade {grade.value}: {RUBRIC_CODE[row]['condition']}"
    if grade == Grade.A:
        reason = (
            "Code grade A: no quantum-vulnerable cryptography found in the files we could read."
        )
    excluded = sum(1 for f in findings if f.context not in CODE_CONTEXTS)
    reasons = [reason]
    if excluded:
        noun = "finding is" if excluded == 1 else "findings are"
        reasons.append(
            f"{excluded} {noun} in tests, examples, docs or vendored files: listed, not counted."
        )
    return GradeResult(grade=grade, base=None, caps=[], reasons=reasons)


def overall_grade(grades: Iterable[Grade]) -> Grade:
    """Worst graded value; ``Grade.NOT_GRADED`` if nothing was graded."""
    graded = [g for g in grades if g != Grade.NOT_GRADED]
    return worst(graded) if graded else Grade.NOT_GRADED
