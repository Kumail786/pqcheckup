"""Platform fingerprints from headers, certificate issuer and SSH banner (IMPLEMENTATION_PLAN §5.6).

Rules live in ``pqcheckup/knowledge/fingerprints.toml`` and are validated on load (bad files raise
``KnowledgeError``). :func:`detect_platforms` is pure: same inputs, same output, no I/O beyond the
cached rule load.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from importlib import resources

from pqcheckup import constants
from pqcheckup.errors import KnowledgeError
from pqcheckup.models import CertResult, Confidence, PlatformMatch, SshResult

__all__ = ["FingerprintRule", "detect_platforms", "load_rules", "parse_rules"]

SOURCES = ("header", "cert_issuer_org", "ssh_banner")
_CONFIDENCE_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}
_MAX_VALUE = 1024
_EVIDENCE_MAX = 300


@dataclass(frozen=True)
class FingerprintRule:
    id: str
    platform: str
    name: str
    layer: str
    source: str
    field: str | None
    regex: re.Pattern[str]
    confidence: Confidence
    observed: str | None = None


def parse_rules(data: Mapping[str, object]) -> tuple[FingerprintRule, ...]:
    """Validate parsed TOML and build rules. Raises ``KnowledgeError``."""
    if data.get("schema_version") != 1:
        raise KnowledgeError("fingerprints.toml: schema_version must be 1")
    names = data.get("names", {})
    if not isinstance(names, Mapping):
        raise KnowledgeError("fingerprints.toml: [names] must be a table")
    raw_rules = data.get("rule", [])
    if not isinstance(raw_rules, list) or not raw_rules:
        raise KnowledgeError("fingerprints.toml: no [[rule]] entries")
    seen: set[str] = set()
    rules: list[FingerprintRule] = []
    for index, raw in enumerate(raw_rules):
        where = f"fingerprints.toml rule #{index + 1}"
        if not isinstance(raw, Mapping):
            raise KnowledgeError(f"{where}: not a table")
        rule_id = raw.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            raise KnowledgeError(f"{where}: missing id")
        where = f"fingerprints.toml rule {rule_id!r}"
        if rule_id in seen:
            raise KnowledgeError(f"{where}: duplicate id")
        seen.add(rule_id)
        platform = raw.get("platform")
        if platform not in constants.PLATFORM_KEYS:
            raise KnowledgeError(f"{where}: unknown platform {platform!r}")
        layer = raw.get("layer")
        if layer not in constants.PLATFORM_LAYERS:
            raise KnowledgeError(f"{where}: unknown layer {layer!r}")
        source = raw.get("source")
        if source not in SOURCES:
            raise KnowledgeError(f"{where}: unknown source {source!r}")
        field = raw.get("field")
        if source == "header":
            if not isinstance(field, str) or not field or field != field.lower():
                raise KnowledgeError(f"{where}: header rules need a lower-case field")
        elif field is not None:
            raise KnowledgeError(f"{where}: field is only valid for header rules")
        pattern = raw.get("pattern")
        if not isinstance(pattern, str) or len(pattern) > 300:
            raise KnowledgeError(f"{where}: pattern must be a string of ≤300 characters")
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise KnowledgeError(f"{where}: bad pattern: {exc}") from exc
        if regex.groupindex and set(regex.groupindex) != {"version"}:
            raise KnowledgeError(f"{where}: the only allowed named group is 'version'")
        try:
            confidence = Confidence(raw.get("confidence"))
        except ValueError as exc:
            raise KnowledgeError(f"{where}: bad confidence") from exc
        name = raw.get("name", names.get(platform))
        if not isinstance(name, str) or not name:
            raise KnowledgeError(f"{where}: no display name for platform {platform!r}")
        observed = raw.get("observed")
        if observed is not None and not isinstance(observed, str):
            raise KnowledgeError(f"{where}: observed must be a string")
        unknown = set(raw) - {
            "id",
            "platform",
            "layer",
            "source",
            "field",
            "pattern",
            "confidence",
            "observed",
            "name",
        }
        if unknown:
            raise KnowledgeError(f"{where}: unknown keys {sorted(unknown)}")
        rules.append(
            FingerprintRule(
                id=rule_id,
                platform=str(platform),
                name=name,
                layer=str(layer),
                source=str(source),
                field=field,
                regex=regex,
                confidence=confidence,
                observed=observed,
            )
        )
    return tuple(rules)


@cache
def load_rules() -> tuple[FingerprintRule, ...]:
    """Load and validate the packaged ``fingerprints.toml`` (cached)."""
    try:
        text = (
            resources.files("pqcheckup.knowledge")
            .joinpath("fingerprints.toml")
            .read_text(encoding="utf-8")
        )
        data = tomllib.loads(text)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise KnowledgeError(f"fingerprints.toml: {exc}") from exc
    return parse_rules(data)


def _value_for(
    rule: FingerprintRule,
    headers: Mapping[str, str],
    cert: CertResult | None,
    ssh: SshResult | None,
) -> tuple[str, str] | None:
    """(label, value) the rule inspects, or None when the signal is absent."""
    if rule.source == "header":
        assert rule.field is not None  # noqa: S101 - guaranteed by parse_rules
        value = headers.get(rule.field)
        return None if value is None else (rule.field, value)
    if rule.source == "cert_issuer_org":
        if cert is None or not cert.chain or cert.chain[0].issuer_org is None:
            return None
        return "certificate issuer O", cert.chain[0].issuer_org
    if ssh is None or not ssh.banner:
        return None
    return "ssh banner", ssh.banner


def detect_platforms(
    headers: Mapping[str, str],
    cert: CertResult | None,
    ssh: SshResult | None,
    *,
    rules: Sequence[FingerprintRule] | None = None,
) -> list[PlatformMatch]:
    """Match every rule; one result per platform key (highest confidence wins).

    Results are ordered by layer (``constants.PLATFORM_LAYERS``), then by first matching rule.
    """
    active = load_rules() if rules is None else rules
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    best: dict[str, tuple[int, PlatformMatch]] = {}
    for order, rule in enumerate(active):
        signal = _value_for(rule, lowered, cert, ssh)
        if signal is None:
            continue
        label, value = signal
        match = rule.regex.search(value[:_MAX_VALUE])
        if match is None:
            continue
        version = match.groupdict().get("version") or None
        candidate = PlatformMatch(
            key=rule.platform,
            name=rule.name,
            layer=rule.layer,
            version=version,
            evidence=f"{label}: {value}"[:_EVIDENCE_MAX],
            confidence=rule.confidence,
        )
        current = best.get(rule.platform)
        if current is None:
            best[rule.platform] = (order, candidate)
            continue
        old = current[1]
        better = _CONFIDENCE_RANK[candidate.confidence] > _CONFIDENCE_RANK[old.confidence]
        same = _CONFIDENCE_RANK[candidate.confidence] == _CONFIDENCE_RANK[old.confidence]
        if better or (same and old.version is None and candidate.version is not None):
            best[rule.platform] = (current[0], candidate)
    layer_rank = {layer: i for i, layer in enumerate(constants.PLATFORM_LAYERS)}
    ordered = sorted(best.values(), key=lambda item: (layer_rank.get(item[1].layer, 99), item[0]))
    return [match for _, match in ordered]
