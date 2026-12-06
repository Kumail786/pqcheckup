"""Resource limits shared by the code scanner (findings caps and the time budget)."""

from __future__ import annotations

import time

__all__ = [
    "MAX_FINDINGS_PER_RULE_PER_FILE",
    "MAX_FINDINGS_PER_SCAN",
    "DeadlineReached",
    "check_deadline",
]

#: At most this many findings of one rule in one file are kept.
MAX_FINDINGS_PER_RULE_PER_FILE = 50
#: At most this many findings are kept per scan; the scan stops (truncated) when it is reached.
MAX_FINDINGS_PER_SCAN = 5_000


class DeadlineReached(Exception):
    """Raised inside a file's scan when the scan's time budget has run out."""


def check_deadline(deadline: float | None) -> None:
    """Raise ``DeadlineReached`` if ``time.monotonic()`` is past ``deadline``."""
    if deadline is not None and time.monotonic() > deadline:
        raise DeadlineReached
