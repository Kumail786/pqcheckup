"""Optional private live-host expectations for the ``network`` tests.

The public live tests only name large public sites. Expectations for any other hosts live in a
TOML file kept outside the repository. Point ``PQCHECKUP_LIVE_HOSTS`` at that file to include
them; when the variable is unset, those cases are skipped.

File format: one ``[[host]]`` table per host. Only ``host`` and ``kex_status`` are required.

Endpoint checks (``tests/net/test_live_network.py``):
    kex_status         expected TCP key-exchange status, e.g. "pq_default", "no_tls13"
    preferred_group    group picked for a client offering X25519MLKEM768 + x25519 (e.g. 0x11EC)
    supported_groups   groups that must probe as supported (e.g. [0x11EC])
    tls_versions       e.g. { tls1_0 = false, tls1_1 = false, tls1_2 = true, tls1_3 = false }
    control_alert      TLS alert sent in answer to the control hello (e.g. 70)
    platforms          platform keys that must be detected (e.g. ["sucuri"])
    cert_trusted       whether the certificate chain must be trusted
    http3_pq           HTTP/3 must give X25519MLKEM768 (same checks as for the public hosts)

Report checks (``tests/test_e2e_live.py``; a host joins the end-to-end scan only with ``grade``):
    grade                 expected endpoint grade (A B C D F, or ?)
    findings_include      rule ids that must be reported for this host
    findings_exclude      rule ids that must not be reported for this host
    finding_algorithms    { rule id = algorithm } for this host's findings
    remediations_include  remediation ids that must be linked to this host's findings

``note`` is free text and is ignored.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import pytest

from pqcheckup.models import KexStatus

ENV_VAR = "PQCHECKUP_LIVE_HOSTS"
GRADE_ORDER = ("A", "B", "C", "D", "F")
TLS_VERSION_KEYS = frozenset({"tls1_0", "tls1_1", "tls1_2", "tls1_3"})


@dataclass(frozen=True, kw_only=True)
class LiveHost:
    host: str
    kex_status: KexStatus
    note: str = ""
    preferred_group: int | None = None
    supported_groups: tuple[int, ...] = ()
    tls_versions: dict[str, bool] = field(default_factory=dict)
    control_alert: int | None = None
    platforms: tuple[str, ...] = ()
    cert_trusted: bool | None = None
    http3_pq: bool = False
    grade: str | None = None
    findings_include: tuple[str, ...] = ()
    findings_exclude: tuple[str, ...] = ()
    finding_algorithms: dict[str, str] = field(default_factory=dict)
    remediations_include: tuple[str, ...] = ()


_TUPLE_FIELDS = frozenset(
    {
        "supported_groups",
        "platforms",
        "findings_include",
        "findings_exclude",
        "remediations_include",
    }
)
_KNOWN = frozenset(f.name for f in fields(LiveHost))


def _parse_host(raw: dict[str, Any], where: str) -> LiveHost:
    unknown = set(raw) - _KNOWN
    if unknown:
        raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
    if not isinstance(raw.get("host"), str) or not raw["host"]:
        raise ValueError(f"{where}: 'host' is required")
    if "kex_status" not in raw:
        raise ValueError(f"{where}: 'kex_status' is required")
    values = dict(raw)
    values["kex_status"] = KexStatus(raw["kex_status"])
    for name in _TUPLE_FIELDS & set(values):
        values[name] = tuple(values[name])
    if not set(values.get("tls_versions", {})) <= TLS_VERSION_KEYS:
        raise ValueError(f"{where}: tls_versions keys must be in {sorted(TLS_VERSION_KEYS)}")
    grade = values.get("grade")
    if grade is not None and grade not in (*GRADE_ORDER, "?"):
        raise ValueError(f"{where}: grade must be one of A B C D F ?")
    return LiveHost(**values)


def load_live_hosts() -> list[LiveHost]:
    """Hosts from the file named by ``PQCHECKUP_LIVE_HOSTS``; empty when the variable is unset."""
    value = os.environ.get(ENV_VAR, "").strip()
    if not value:
        return []
    path = Path(value).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"{ENV_VAR}={value}: no such file")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    raw_hosts = data.get("host", [])
    hosts = [_parse_host(raw, f"{path.name} [[host]] #{i}") for i, raw in enumerate(raw_hosts)]
    names = [h.host for h in hosts]
    if len(set(names)) != len(names):
        raise ValueError(f"{path.name}: duplicate hosts")
    return hosts


def live_host_params(hosts: Iterable[LiveHost]) -> list[Any]:
    """pytest params, one per host (id = host), or one skipped case when there are none."""
    params = [pytest.param(h, id=h.host) for h in hosts]
    if params:
        return params
    reason = (
        f"{ENV_VAR} is not set: private live hosts skipped"
        if not os.environ.get(ENV_VAR, "").strip()
        else f"no matching hosts in {ENV_VAR}"
    )
    return [pytest.param(None, id="private-hosts", marks=pytest.mark.skip(reason=reason))]


def worst_grade(grades: Iterable[str]) -> str:
    """Overall grade rule (PLAN §6.3): the worst graded value; "?" when nothing is graded."""
    graded = [g for g in grades if g in GRADE_ORDER]
    return max(graded, key=GRADE_ORDER.index) if graded else "?"
