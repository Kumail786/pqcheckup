"""CycloneDX 1.6 CBOM (IMPLEMENTATION_PLAN.md §7.7). Owner: workstream C.

Validated in tests by ``cyclonedx.validation.json.JsonStrictValidator(SchemaVersion.V1_6)``.
Never emits 1.7-only fields (``algorithmFamily``, ``ellipticCurve``, certificate
``serialNumber``/``fingerprint``, ``certificateFileExtension``, ``tlsGroups``,
``tlsSignatureSchemes``) and never emits key bytes (``relatedCryptoMaterialProperties.value``).
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from pqcheckup import constants
from pqcheckup.knowledge import Algorithm, Knowledge, load_knowledge
from pqcheckup.models import (
    CertInfo,
    CodeScanResult,
    EndpointResult,
    GroupSupport,
    Http3Result,
    KeyMaterial,
    Report,
    TlsResult,
    group_kind,
    group_name,
)

__all__ = ["CIPHER_SUITE_NAMES", "build_cbom", "render_cbom"]

SPEC_VERSION = "1.6"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"

# IANA TLS cipher-suite registry names for the suites we send (constants.*_CIPHER_SUITES).
CIPHER_SUITE_NAMES: Mapping[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}
_SUITE_BY_NAME = {v: k for k, v in CIPHER_SUITE_NAMES.items()}
_VERSION_FIELDS = (("1.3", "tls1_3"), ("1.2", "tls1_2"), ("1.1", "tls1_1"), ("1.0", "tls1_0"))
_VERSION_CODES = {0x0304: "1.3", 0x0303: "1.2", 0x0302: "1.1", 0x0301: "1.0"}
_CLASSICAL_CURVES = {
    0x001D: "x25519",
    0x001E: "x448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
}
_FFDHE_BITS = {0x0100: "2048", 0x0101: "3072"}
_KEY_KIND_TYPES = {
    "private_key": "private-key",
    "ssh_private_key": "private-key",
    "pgp_private_key": "private-key",
    "keystore": "private-key",
    "public_key": "public-key",
    "ssh_public_key": "public-key",
    "certificate": "public-key",
    "csr": "public-key",
}
_SLUG = re.compile(r"[^a-z0-9.+_-]+")


def _slug(text: str) -> str:
    return _SLUG.sub("-", text.lower()).strip("-") or "unknown"


def _prop(name: str, value: object) -> dict[str, str]:
    return {"name": name, "value": str(value)}


def _algorithm_properties(alg: Algorithm | None, **override: Any) -> dict[str, Any]:
    cb: Mapping[str, Any] = alg.cbom if alg is not None else {"primitive": "unknown"}
    props: dict[str, Any] = {"primitive": cb.get("primitive", "unknown")}
    pset = override.get("parameter_set", cb.get("parameter_set"))
    if pset:
        props["parameterSetIdentifier"] = str(pset)
    curve = override.get("curve", cb.get("curve"))
    if curve:
        props["curve"] = str(curve)
    if cb.get("mode"):
        props["mode"] = cb["mode"]
    functions = list(cb.get("functions", ()))
    if functions:
        props["cryptoFunctions"] = functions
    if cb.get("classical_level") is not None:
        props["classicalSecurityLevel"] = int(cb["classical_level"])
    if cb.get("nist_q_level") is not None:
        props["nistQuantumSecurityLevel"] = int(cb["nist_q_level"])
    return props


class _Bom:
    def __init__(self, kb: Knowledge) -> None:
        self.kb = kb
        self.components: dict[str, dict[str, Any]] = {}
        self.deps: dict[str, list[str]] = {}

    def add(self, ref: str, component: dict[str, Any]) -> str:
        if ref not in self.components:
            self.components[ref] = {"bom-ref": ref, **component}
        return ref

    def depend(self, ref: str, on: Iterable[str]) -> None:
        cur = self.deps.setdefault(ref, [])
        for o in on:
            if o not in cur and o != ref:
                cur.append(o)

    # -------------------------------------------------------------- algorithm assets
    def algorithm(
        self,
        ref: str,
        name: str,
        alg_id: str | None,
        *,
        properties: list[dict[str, str]] | None = None,
        oid: str | None = None,
        **override: Any,
    ) -> str:
        alg = self.kb.algorithms.get(alg_id) if alg_id else None
        crypto: dict[str, Any] = {
            "assetType": "algorithm",
            "algorithmProperties": _algorithm_properties(alg, **override),
        }
        if oid is None and alg is not None and len(alg.oids) == 1:
            oid = alg.oids[0]
        if oid:
            crypto["oid"] = oid
        comp: dict[str, Any] = {
            "type": "cryptographic-asset",
            "name": name,
            "cryptoProperties": crypto,
        }
        props = list(properties or [])
        if alg is not None:
            props.append(_prop("pqcheckup:algorithm_id", alg.id))
            props.append(_prop("pqcheckup:quantum_status", alg.quantum))
        if props:
            comp["properties"] = props
        return self.add(ref, comp)

    def tls_group(self, code: int) -> str:
        name = group_name(code)
        alg = self.kb.algorithm_for_group(code)
        props: list[dict[str, str]] = [_prop("pqcheckup:tls:group_code", f"0x{code:04x}")]
        if alg is not None and alg.cbom.get("hybrid"):
            props.append(_prop("pqcheckup:hybrid_components", ",".join(alg.cbom["hybrid"])))
        if group_kind(code) == "pq_obsolete":
            props.append(_prop("pqcheckup:status", "obsolete"))
        override: dict[str, Any] = {}
        if code in _CLASSICAL_CURVES:
            override["curve"] = _CLASSICAL_CURVES[code]
        if code in _FFDHE_BITS:
            override["parameter_set"] = _FFDHE_BITS[code]
        return self.algorithm(
            f"crypto/algorithm/{_slug(name)}",
            name,
            alg.id if alg else None,
            properties=props,
            **override,
        )

    def key_algorithm(self, alg_id: str, size: int | None, curve: str | None) -> str:
        variant = alg_id
        override: dict[str, Any] = {}
        if size and alg_id in ("RSA", "DSA"):
            variant = f"{alg_id}-{size}"
            override["parameter_set"] = str(size)
        elif curve:
            variant = f"{alg_id}-{curve}"
            override["curve"] = curve
        return self.algorithm(f"crypto/algorithm/{_slug(variant)}", variant, alg_id, **override)

    def signature_algorithm(self, name: str, oid: str) -> str:
        comp_ref = f"crypto/algorithm/sig/{_slug(name)}"
        if comp_ref in self.components:
            return comp_ref
        self.add(
            comp_ref,
            {
                "type": "cryptographic-asset",
                "name": name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "cryptoFunctions": ["sign", "verify"],
                    },
                    **({"oid": oid} if oid else {}),
                },
            },
        )
        return comp_ref

    def ssh_algorithm(self, name: str, *, host_key: bool) -> str:
        if host_key:
            pq = name.startswith(constants.SSH_PQ_HOSTKEY_PREFIX)
            props: dict[str, Any] = {
                "primitive": "signature",
                "cryptoFunctions": ["sign", "verify"],
            }
        else:
            pq = name in constants.SSH_PQ_KEX
            props = {
                "primitive": "kem" if pq else "key-agree",
                "cryptoFunctions": ["keygen", "keyderive"],
            }
        if not pq:
            props["nistQuantumSecurityLevel"] = 0
        return self.add(
            f"crypto/algorithm/ssh/{_slug(name)}",
            {
                "type": "cryptographic-asset",
                "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "properties": [_prop("pqcheckup:ssh:post_quantum", "true" if pq else "false")],
            },
        )

    # -------------------------------------------------------------- endpoints
    def endpoint(self, ep: EndpointResult) -> str:
        key = f"{ep.host}:{ep.port}"
        target = self.add(
            f"target:{key}",
            {
                "type": "application",
                "name": key,
                "properties": [_prop("pqcheckup:ip", ep.ip or "")] if ep.ip else [],
            },
        )
        if not self.components[target]["properties"]:
            del self.components[target]["properties"]
        refs: list[str] = []
        if ep.tls is not None and ep.tls.reachable:
            refs.extend(self.tls(ep, ep.tls))
        if ep.http3 is not None and ep.http3.tested:
            refs.append(self.http3(ep, ep.http3))
        if ep.cert is not None and ep.cert.chain:
            for c in sorted(ep.cert.chain, key=lambda c: c.position):
                refs.append(self.certificate(ep, c))
        if ep.ssh is not None and ep.ssh.reachable:
            refs.append(self.ssh(ep))
        self.depend(target, refs)
        return target

    def tls(self, ep: EndpointResult, tls: TlsResult) -> list[str]:
        key = f"{ep.host}:{ep.port}"
        supported = [g.code for g in tls.groups if g.support == GroupSupport.SUPPORTED]
        if tls.preferred_group is not None and tls.preferred_group not in supported:
            supported.append(tls.preferred_group)
        control = tls.control
        chosen = control.selected_group if control is not None and control.is_hrr else None
        if chosen is not None and chosen not in supported:
            supported.append(chosen)
        group_refs = [self.tls_group(code) for code in supported]

        suites: dict[str, set[int]] = {}
        probes = [tls.control, tls.preference, tls.realistic, *(g.probe for g in tls.groups)]
        for p in [*probes, *tls.legacy_probes]:
            if p is None or p.cipher_suite is None:
                continue
            version = _VERSION_CODES.get(p.selected_version or 0)
            if version is None and p.name.startswith("version:tls"):
                version = p.name.removeprefix("version:tls")
            if version:
                suites.setdefault(version, set()).add(p.cipher_suite)
        if ep.cert is not None and ep.cert.negotiated_cipher in _SUITE_BY_NAME:
            proto = (ep.cert.negotiated_protocol or "").removeprefix("TLSv")
            if proto in dict(_VERSION_FIELDS):
                suites.setdefault(proto, set()).add(_SUITE_BY_NAME[ep.cert.negotiated_cipher])

        refs: list[str] = []
        for version, field in _VERSION_FIELDS:
            if getattr(tls.versions, field) is not True:
                continue
            proto_props: dict[str, Any] = {"type": "tls", "version": version}
            suite_list = []
            for code in sorted(suites.get(version, ())):
                suite: dict[str, Any] = {
                    "name": CIPHER_SUITE_NAMES.get(code, f"0x{code:04X}"),
                    "identifiers": [f"0x{code >> 8:02X}", f"0x{code & 0xFF:02X}"],
                }
                if version == "1.3" and group_refs:
                    suite["algorithms"] = list(group_refs)
                suite_list.append(suite)
            if suite_list:
                proto_props["cipherSuites"] = suite_list
            if version == "1.3" and group_refs:
                proto_props["cryptoRefArray"] = list(group_refs)
            props = []
            if version == "1.3":
                props.append(
                    _prop(
                        "pqcheckup:tls:supported_groups", ",".join(group_name(c) for c in supported)
                    )
                )
                if tls.preferred_group is not None:
                    props.append(
                        _prop("pqcheckup:tls:preferred_group", group_name(tls.preferred_group))
                    )
                props.append(_prop("pqcheckup:tls:kex_status", tls.kex_status))
            ref = self.add(
                f"crypto/protocol/tls@{version}/{key}",
                {
                    "type": "cryptographic-asset",
                    "name": f"TLS {version}",
                    "version": version,
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": proto_props,
                    },
                    **({"properties": props} if props else {}),
                },
            )
            if version == "1.3":
                self.depend(ref, group_refs)
            refs.append(ref)
        return refs

    def http3(self, ep: EndpointResult, h3: Http3Result) -> str:
        """TLS 1.3 as HTTP/3 browsers see it (QUIC over UDP), separate from the TCP protocol."""
        key = f"{ep.host}:{ep.port}"
        codes = list(h3.pq_groups)
        if h3.preferred_group is not None and h3.preferred_group not in codes:
            codes.insert(0, h3.preferred_group)
        group_refs = [self.tls_group(code) for code in codes]
        suites = sorted({p.cipher_suite for p in h3.probes if p.cipher_suite is not None})
        proto: dict[str, Any] = {"type": "tls", "version": "1.3"}
        if suites:
            proto["cipherSuites"] = [
                {
                    "name": CIPHER_SUITE_NAMES.get(code, f"0x{code:04X}"),
                    "identifiers": [f"0x{code >> 8:02X}", f"0x{code & 0xFF:02X}"],
                    **({"algorithms": list(group_refs)} if group_refs else {}),
                }
                for code in suites
            ]
        if group_refs:
            proto["cryptoRefArray"] = list(group_refs)
        props = [
            _prop("pqcheckup:transport", "quic"),
            _prop("pqcheckup:http3:udp_port", h3.port),
            _prop("pqcheckup:tls:supported_groups", ",".join(group_name(c) for c in codes)),
            _prop("pqcheckup:http3:kex_status", h3.kex_status or ""),
        ]
        if h3.preferred_group is not None:
            props.append(_prop("pqcheckup:tls:preferred_group", group_name(h3.preferred_group)))
        ref = self.add(
            f"crypto/protocol/quic-tls@1.3/{key}",
            {
                "type": "cryptographic-asset",
                "name": "TLS 1.3 over QUIC (HTTP/3)",
                "version": "1.3",
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": proto},
                "properties": props,
            },
        )
        self.depend(ref, group_refs)
        return ref

    def certificate(self, ep: EndpointResult, c: CertInfo) -> str:
        key_ref = self.public_key(ep, c)
        sig_ref = self.signature_algorithm(c.signature_algorithm, c.signature_oid)
        ref = self.add(
            f"crypto/certificate/{ep.host}/sha256:{c.sha256_fingerprint[:16]}",
            {
                "type": "cryptographic-asset",
                "name": c.subject or f"certificate {c.position}",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": c.subject,
                        "issuerName": c.issuer,
                        "notValidBefore": c.not_before,
                        "notValidAfter": c.not_after,
                        "signatureAlgorithmRef": sig_ref,
                        "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                    },
                },
                "properties": [
                    _prop("pqcheckup:sha256_fingerprint", c.sha256_fingerprint),
                    _prop("pqcheckup:spki_sha256", c.spki_sha256),
                    _prop("pqcheckup:serial_hex", c.serial_hex),
                    _prop("pqcheckup:chain_position", c.position),
                    _prop("pqcheckup:is_ca", str(c.is_ca).lower()),
                ],
            },
        )
        self.depend(ref, [key_ref, sig_ref])
        return ref

    def public_key(self, ep: EndpointResult, c: CertInfo) -> str:
        alg_ref = self.key_algorithm(c.key_algorithm, c.key_size, c.curve)
        material: dict[str, Any] = {
            "type": "public-key",
            "algorithmRef": alg_ref,
            "format": "SubjectPublicKeyInfo",
        }
        if c.key_size:
            material["size"] = c.key_size
        return self.add(
            f"crypto/key/{ep.host}/spki:{c.spki_sha256[:16]}",
            {
                "type": "cryptographic-asset",
                "name": f"{c.key_algorithm} public key ({c.subject})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": material,
                },
                "properties": [_prop("pqcheckup:spki_sha256", c.spki_sha256)],
            },
        )

    def ssh(self, ep: EndpointResult) -> str:
        ssh = ep.ssh
        assert ssh is not None  # noqa: S101 - checked by the caller
        kex = [k for k in ssh.kex_algorithms if k not in constants.SSH_PSEUDO_KEX]
        refs = [self.ssh_algorithm(k, host_key=False) for k in kex]
        refs += [self.ssh_algorithm(h, host_key=True) for h in ssh.host_key_algorithms]
        proto: dict[str, Any] = {"type": "ssh", "version": "2.0"}
        if refs:
            proto["cryptoRefArray"] = refs
        props = [
            _prop("pqcheckup:ssh:kex_algorithms", ",".join(kex)),
            _prop("pqcheckup:ssh:host_key_algorithms", ",".join(ssh.host_key_algorithms)),
            _prop("pqcheckup:ssh:port", ssh.port),
        ]
        if ssh.banner:
            props.append(_prop("pqcheckup:ssh:banner", ssh.banner))
        ref = self.add(
            f"crypto/protocol/ssh/{ep.host}:{ssh.port}",
            {
                "type": "cryptographic-asset",
                "name": "SSH 2.0",
                "version": "2.0",
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": proto},
                "properties": props,
            },
        )
        self.depend(ref, refs)
        return ref

    # -------------------------------------------------------------- code
    def code(self, code: CodeScanResult) -> str:
        target = self.add(
            f"target:code:{code.root_label}",
            {"type": "application", "name": code.root_label},
        )
        occurrences: dict[str, list[dict[str, Any]]] = {}
        for f in code.findings:
            if not f.algorithm:
                continue
            loc = f.location
            occ: dict[str, Any] = {"location": loc.path if loc else code.root_label}
            if loc and loc.line:
                occ["location"] = f"{loc.path}#L{loc.line}"
                occ["line"] = loc.line
            occ["additionalContext"] = f.rule_id
            occurrences.setdefault(f.algorithm, []).append(occ)
        refs: list[str] = []
        for alg_id, occs in sorted(occurrences.items()):
            ref = self.algorithm(f"crypto/algorithm/code/{_slug(alg_id)}", alg_id, alg_id)
            self.components[ref]["evidence"] = {"occurrences": occs}
            refs.append(ref)
        for i, km in enumerate(code.key_material):
            refs.append(self.key_material(km, i))
        self.depend(target, refs)
        return target

    def key_material(self, km: KeyMaterial, index: int) -> str:
        material: dict[str, Any] = {"type": _KEY_KIND_TYPES.get(km.kind, "unknown")}
        if km.algorithm:
            material["algorithmRef"] = self.key_algorithm(km.algorithm, km.key_size, km.curve)
        if km.key_size:
            material["size"] = km.key_size
        if km.not_after:
            material["expirationDate"] = km.not_after
        props = [_prop("pqcheckup:path", km.path), _prop("pqcheckup:kind", km.kind)]
        if km.fingerprint_sha256:
            props.append(_prop("pqcheckup:fingerprint", km.fingerprint_sha256))
        if km.encrypted is not None:
            props.append(_prop("pqcheckup:encrypted", str(km.encrypted).lower()))
        ident = (km.fingerprint_sha256 or f"{km.path}:{km.line}:{index}")[:16]
        return self.add(
            f"crypto/key/code/{_slug(ident)}",
            {
                "type": "cryptographic-asset",
                "name": f"{km.label or km.kind} ({km.path})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": material,
                },
                "properties": props,
            },
        )


def build_cbom(report: Report) -> dict[str, Any]:
    """The CBOM as a JSON-ready dict."""
    bom = _Bom(load_knowledge())
    targets = [bom.endpoint(ep) for ep in report.endpoints]
    if report.code is not None:
        targets.append(bom.code(report.code))
    root = f"scan:{report.scan_id}"
    deps = [{"ref": root, "dependsOn": targets}]
    for ref in bom.components:
        on = [d for d in bom.deps.get(ref, []) if d in bom.components]
        deps.append({"ref": ref, "dependsOn": on})
    return {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'pqcheckup:' + report.scan_id)}",
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqcheckup",
                        "version": report.tool.version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root,
                "name": f"pqcheckup scan {report.scan_id}",
            },
            "properties": [
                _prop("pqcheckup:knowledge_reviewed", report.tool.knowledge_reviewed),
                _prop("pqcheckup:rubric_version", constants.RUBRIC_VERSION),
            ],
        },
        "components": list(bom.components.values()),
        "dependencies": deps,
    }


def render_cbom(report: Report) -> str:
    return json.dumps(build_cbom(report), indent=2, ensure_ascii=False)
