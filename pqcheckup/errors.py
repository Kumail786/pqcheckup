"""Frozen exception hierarchy (IMPLEMENTATION_PLAN.md §3.3). Coordinator-owned."""

from __future__ import annotations


class PqcheckupError(Exception):
    """Base class for every error Post-Quantum Checkup raises on purpose."""


class InvalidTarget(PqcheckupError):
    """The target text is not a usable host / host:port / URL."""


class ResolutionError(PqcheckupError):
    """DNS resolution failed or timed out."""


class BlockedAddress(PqcheckupError):
    """A resolved address is forbidden under ``IpPolicy.PUBLIC_ONLY`` (SSRF guard)."""

    def __init__(self, host: str, ip: str, reason: str) -> None:
        self.host = host
        self.ip = ip
        self.reason = reason
        super().__init__(f"blocked: {host} resolves to a {reason} address")


class ArchiveRejected(PqcheckupError):
    """An uploaded archive violates the zip safety limits (§6.6)."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"archive rejected: {reason}")


class RuleError(PqcheckupError):
    """A rule file failed schema validation or the ReDoS lint."""


class KnowledgeError(PqcheckupError):
    """A knowledge file (algorithms/compliance/remediation/fingerprints/packages) is invalid."""
