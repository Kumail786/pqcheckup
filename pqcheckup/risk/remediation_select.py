"""Remediation selection (IMPLEMENTATION_PLAN.md §7.2). Owner: workstream C.

1. Take the knowledge entries whose ``applies_to`` contains the rule id.
2. Keep those whose platform was detected and whose ``when`` condition holds.
3. Order them by layer: cdn, load_balancer, web_server, tls_library, os, ssh_server, hosting.
4. Keep at most 3. If none remain, use the generic entries (``platforms=["*"]``, at most 2).

``TLS-NO-TLS13`` always starts with ``tls.enable_tls13`` followed by up to two platform entries.
Advice is never shown for a platform that was not detected (PLAN §7.2).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from pqcheckup.constants import PLATFORM_LAYERS
from pqcheckup.knowledge import Knowledge, Remediation, version_lt
from pqcheckup.models import Confidence, Finding, PlatformMatch

__all__ = ["MAX_GENERIC", "MAX_PLATFORM", "detected_platforms", "select"]

MAX_PLATFORM = 3
MAX_GENERIC = 2
_CONF_RANK = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}


def detected_platforms(platforms: Iterable[PlatformMatch]) -> dict[str, PlatformMatch]:
    """Platforms by key, keeping the most confident match (then the first seen)."""
    out: dict[str, PlatformMatch] = {}
    for p in platforms:
        cur = out.get(p.key)
        if cur is None or _CONF_RANK[p.confidence] < _CONF_RANK[cur.confidence]:
            out[p.key] = p
    return out


def _when_holds(rem: Remediation, detected: dict[str, PlatformMatch]) -> bool:
    if not rem.when:
        return True
    match = detected.get(rem.when["platform"])
    if match is None:
        return False
    if not match.version:
        return True  # version unknown: the advice may apply, and the steps say how to check
    try:
        return version_lt(match.version, rem.when["version_lt"])
    except ValueError:
        return True


def _layer_rank(rem: Remediation, detected: dict[str, PlatformMatch]) -> int | None:
    ranks = [
        PLATFORM_LAYERS.index(detected[k].layer)
        for k in rem.platforms
        if k in detected and detected[k].layer in PLATFORM_LAYERS
    ]
    return min(ranks) if ranks else None


def select(finding: Finding | str, platforms: Sequence[PlatformMatch], kb: Knowledge) -> list[str]:
    """Remediation ids for ``finding`` (or a bare rule id) given the detected ``platforms``."""
    rule_id = finding if isinstance(finding, str) else finding.rule_id
    detected = detected_platforms(platforms)
    candidates = [r for r in kb.remediations.values() if rule_id in r.applies_to]
    order = {rid: i for i, rid in enumerate(kb.remediations)}

    ranked: list[tuple[int, int, str]] = []
    for rem in candidates:
        rank = _layer_rank(rem, detected)
        if rank is None or not _when_holds(rem, detected):
            continue
        ranked.append((rank, order[rem.id], rem.id))
    platform_ids = [rid for _, _, rid in sorted(ranked)]
    generic_ids = [r.id for r in candidates if r.is_generic][:MAX_GENERIC]

    if rule_id == "TLS-NO-TLS13":
        lead = "tls.enable_tls13"
        rest = [rid for rid in platform_ids if rid != lead][: MAX_PLATFORM - 1]
        if rest:
            return [lead, *rest]
        return [lead, *[rid for rid in generic_ids if rid != lead]][:MAX_GENERIC]
    if platform_ids:
        return platform_ids[:MAX_PLATFORM]
    return generic_ids
