"""Review fix #4: a weak self-signed leaf with CA:TRUE gets CERT-WEAK (grade F), not a pass.

`openssl req -x509 -newkey rsa:1024 -sha1` marks the certificate CA:TRUE by default; it was
treated as a trust anchor and skipped, grading C instead of F.
"""

from __future__ import annotations

import dataclasses

from pqcheckup.knowledge import load_knowledge
from pqcheckup.risk.endpoint_findings import findings_for_endpoint
from tests.risk.factories import endpoint

KB = load_knowledge()


def _weak_self_signed_ca_leaf():
    ep = endpoint("endpoint_weak_cert")
    assert ep.cert is not None
    leaf = min(ep.cert.chain, key=lambda c: c.position)
    weak_leaf = dataclasses.replace(
        leaf,
        self_signed=True,
        is_ca=True,
        key_algorithm="RSA",
        key_size=1024,
        signature_hash="SHA-1",
    )
    cert = dataclasses.replace(ep.cert, chain=[weak_leaf])
    return dataclasses.replace(ep, cert=cert)


def test_weak_self_signed_ca_leaf_is_flagged() -> None:
    rules = [f.rule_id for f in findings_for_endpoint(_weak_self_signed_ca_leaf(), KB)]
    assert "CERT-WEAK" in rules


def test_weak_root_beyond_leaf_is_still_ignored() -> None:
    ep = endpoint("endpoint_weak_cert")
    assert ep.cert is not None
    chain = sorted(ep.cert.chain, key=lambda c: c.position)
    strong_leaf = dataclasses.replace(
        chain[0],
        self_signed=False,
        is_ca=False,
        key_algorithm="EC",
        key_size=256,
        signature_hash="SHA-256",
    )
    weak_root = dataclasses.replace(
        chain[0],
        position=1,
        self_signed=True,
        is_ca=True,
        key_algorithm="RSA",
        key_size=1024,
        signature_hash="SHA-1",
    )
    ep2 = dataclasses.replace(ep, cert=dataclasses.replace(ep.cert, chain=[strong_leaf, weak_root]))
    rules = [f.rule_id for f in findings_for_endpoint(ep2, KB)]
    assert "CERT-WEAK" not in rules
