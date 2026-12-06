"""Target validation and the SSRF pre-check (IMPLEMENTATION_PLAN §8.2)."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from pqcheckup.models import TargetSpec
from pqcheckup.web.db import iso_at
from pqcheckup.web.validation import (
    TargetBlocked,
    TargetRejected,
    normalize_domain,
    normalize_target,
    parent_domains,
)
from tests.web.conftest import FakeDns, Web


@pytest.mark.parametrize(
    ("domain", "port"),
    [
        ("1.2.3.4", "443"),
        ("127.0.0.1", "443"),
        ("[::1]", "443"),
        ("https://[2606:4700:4700::1111]/", "443"),
        ("127.1", "443"),
        ("0x7f.1", "443"),
        ("2130706433", "443"),
        ("localhost", "443"),
        ("foo.internal", "443"),
        ("printer.local", "443"),
        ("www.example", "443"),
        ("site.test", "443"),
        ("abc.onion", "443"),
        ("router.home", "443"),
        ("1.0.0.127.in-addr.arpa", "443"),
        ("example.com:25", "443"),
        ("example.com", "25"),
        ("example.com", "80"),
        ("https://example.com:22/", "443"),
        ("ftp://example.com", "443"),
        ("user@example.com", "443"),
        ("exa mple.com", "443"),
        ("under_score.com", "443"),
        ("-bad.com", "443"),
        ("a" * 64 + ".com", "443"),
        ("x." * 130 + "com", "443"),
        ("", "443"),
        ("a" * 301, "443"),
    ],
)
def test_rejected_targets_are_400(web: Web, domain: str, port: str) -> None:
    response = web.post("/scan", {"domain": domain, "port": port})
    assert response.status_code == 400, domain
    assert 'class="alert alert-error"' in response.text
    assert web.scanner.endpoint_calls == []


def test_name_resolving_to_private_address_is_400(web: Web, fake_dns: FakeDns) -> None:
    fake_dns.answers["intranet.example.org"] = ["10.0.0.1"]
    response = web.scan("intranet.example.org")
    assert response.status_code == 400
    assert "private or reserved address" in response.text
    assert web.scanner.endpoint_calls == []
    assert "intranet.example.org" in fake_dns.queries


@pytest.mark.parametrize(
    "ips",
    [
        ["169.254.169.254"],
        ["127.0.0.1"],
        ["93.184.215.14", "192.168.1.10"],
        ["100.64.0.1"],
        ["::1"],
        ["fd00:ec2::254"],
        ["::ffff:127.0.0.1"],
    ],
)
def test_any_private_answer_blocks(web: Web, fake_dns: FakeDns, ips: list[str]) -> None:
    fake_dns.answers["sneaky.example.org"] = ips
    assert web.scan("sneaky.example.org").status_code == 400
    assert web.scanner.endpoint_calls == []


def test_unresolvable_name_is_400(web: Web, fake_dns: FakeDns) -> None:
    fake_dns.missing.add("nope.example.org")
    response = web.scan("nope.example.org")
    assert response.status_code == 400
    assert "could not find that domain" in response.text
    assert web.scanner.endpoint_calls == []


def test_blocklisted_domain_and_subdomains_are_403(web: Web) -> None:
    now = time.time()
    web.ctx.db.blocklist_add(
        "optedout.example", added_at=iso_at(now), expires_at=iso_at(now + 3600), method="manual"
    )
    web.ctx.db.blocklist_add(
        "blocked.org", added_at=iso_at(now), expires_at=iso_at(now + 3600), method="manual"
    )
    for domain in ("blocked.org", "www.blocked.org", "a.b.blocked.org", "https://BLOCKED.org/"):
        response = web.scan(domain)
        assert response.status_code == 403, domain
        assert "asked us not to scan it" in response.text
    assert web.scanner.endpoint_calls == []
    assert web.scan("notblocked.org").status_code == 303


def test_expired_blocklist_entry_no_longer_blocks(web: Web) -> None:
    now = time.time()
    web.ctx.db.blocklist_add(
        "blocked.org", added_at=iso_at(now - 10), expires_at=iso_at(now - 1), method="manual"
    )
    assert web.scan("blocked.org").status_code == 303


def test_private_targets_only_when_explicitly_allowed(make_web: Callable[..., Web]) -> None:
    web = make_web(allow_private_targets=True)
    response = web.post("/scan", {"domain": "localhost", "port": "4433"})
    assert response.status_code == 303
    spec, options = web.scanner.endpoint_calls[0]
    assert (spec.host, spec.port) == ("localhost", 4433)
    assert options.ip_policy == "any"


# --------------------------------------------------------------------------- unit level
def test_normalize_target_steps() -> None:
    assert normalize_target("  Example.COM.  ") == TargetSpec("example.com", 443)
    assert normalize_target("example.com", "8443") == TargetSpec("example.com", 8443)
    assert normalize_target("example.com:8443", "443") == TargetSpec("example.com", 8443)
    assert normalize_target("https://www.Example.com/a?b#c") == TargetSpec("www.example.com", 443)
    assert normalize_target("bücher.de") == TargetSpec("xn--bcher-kva.de", 443)
    assert normalize_target("xn--bcher-kva.de") == TargetSpec("xn--bcher-kva.de", 443)


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("10.0.0.1", "IP addresses"),
        ("localhost", "full domain name"),
        ("svc.internal", "private networks"),
        ("example.com:8080", "443 or 8443"),
        ("a" * 301, "too long"),
    ],
)
def test_normalize_target_messages(text: str, fragment: str) -> None:
    with pytest.raises(TargetRejected) as exc:
        normalize_target(text)
    assert fragment in exc.value.message


def test_blocklist_receives_every_parent() -> None:
    seen: list[list[str]] = []

    def blocklist(names: object) -> str | None:
        seen.append(list(names))  # type: ignore[call-overload]
        return "example.com" if "example.com" in names else None  # type: ignore[operator]

    with pytest.raises(TargetBlocked):
        normalize_target("a.b.example.com", blocklist=blocklist)
    assert seen == [["a.b.example.com", "b.example.com", "example.com", "com"]]
    assert parent_domains("x.y.z") == ["x.y.z", "y.z", "z"]


def test_normalize_domain_ignores_port_and_scheme() -> None:
    assert normalize_domain("https://Shop.Example.com:8443/x") == "shop.example.com"
    with pytest.raises(TargetRejected):
        normalize_domain("192.168.0.1")
