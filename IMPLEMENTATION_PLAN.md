# Post-Quantum Checkup: Implementation Plan (v1)

Companion to PLAN.md. Paths are relative to the repository root.

## 0. Ground rules
- **Python.** Requires 3.11 or later. Dev runs 3.14.8; CI tests 3.11–3.14.
- **Dependencies:**
  - Engine: stdlib plus `cryptography>=49` only.
  - Web extra: `fastapi`, `uvicorn`, `jinja2`, `python-multipart`.
  - Dev extra: `pytest`, `pytest-timeout`, `httpx`, `ruff`, `cyclonedx-python-lib[json-validation]`.
- **No OpenSSL binary at runtime.** `openssl s_server` is used only in tests and must be OpenSSL 3.5 or later. On this machine that is `/opt/homebrew/bin/openssl` (3.6.5); `/usr/bin/openssl` is LibreSSL and must never be used.
- **Third-party rules and engines.** No Semgrep, CodeQL, GPL or AGPL rules or code. We write our own rules from library documentation. Tree-sitter is deferred to v2.
- **Frozen contracts.** `models.py`, `constants.py`, `errors.py`, `serialization.py` and all stub signatures are frozen after Phase 0. Changes follow §10.3.
- **Never emit or log:** private-key bytes; code snippets in web mode; raw client IPs; lead personal data.
- **Style.** ruff (E, F, W, I, B, UP, S, SIM, RUF), line length 100, `from __future__ import annotations`, full type hints.

## 1. Repository layout (owner in brackets)
```
README.md [coord skeleton; links docs/*]   LICENSE (Apache-2.0) NOTICE .gitignore pyproject.toml [coord]
tools/prototype_hrr_probe.py [coord: moved unchanged from repo root]   tools/make_golden.py [coord]
action.yml Dockerfile .dockerignore docker-entrypoint.sh fly.toml .github/workflows/ci.yml [D]
docs/scanning.md [A]  docs/rules.md [B]  docs/grading.md docs/cli.md [C]  docs/web.md docs/github-action.md [D]
pqcheckup/__init__.py py.typed models.py constants.py errors.py serialization.py [coord, frozen]
pqcheckup/__main__.py cli.py [C]   pqcheckup/api.py [C; stub by coord]
pqcheckup/net/__init__.py ipguard.py resolve.py connect.py tlswire.py tlsprobe.py mlkem_share.py
           certs.py ssh.py fingerprint.py [A]   pqcheckup/net/scan.py [A; stub by coord]
pqcheckup/code/__init__.py classify.py strip.py rules.py manifests.py configs.py keys.py [B]
pqcheckup/code/sources.py engine.py [B; stubs by coord]
pqcheckup/rules/code/{python,javascript,java,go,csharp,php,ruby,rust,c,swift}.toml [B]
pqcheckup/rules/config/{nginx,apache,haproxy,ssh,openssl,terraform}.toml [B]
pqcheckup/knowledge/__init__.py algorithms.toml compliance.toml remediation.toml [C]
pqcheckup/knowledge/fingerprints.toml [A]   pqcheckup/knowledge/packages.toml [B]
pqcheckup/risk/__init__.py endpoint_findings.py scoring.py remediation_select.py [C]
pqcheckup/risk/grading.py engine.py [C; stubs by coord]
pqcheckup/report/__init__.py [C; stub by coord]  json_report.py html.py cbom.py sarif.py markdown.py copy.py
           assets/report.css [C]
pqcheckup/web/__init__.py config.py db.py jobs.py security.py validation.py optout.py admin.py
           routes_pages.py routes_scan.py routes_code.py routes_forms.py [D]   web/app.py [D; stub by coord]
pqcheckup/web/templates/{base,index,result,code,code_result,audit,audit_thanks,optout,about,terms,
           privacy,error}.html  pqcheckup/web/static/{app.css,app.js,favicon.svg} [D]
tests/__init__.py conftest.py test_contracts.py helpers/__init__.py helpers/pki.py
      data/golden/*.json [coord]   tests/test_e2e_live.py [coord, Phase 2]
tests/net/{__init__,openssl_server,fake_tls,fake_ssh,test_tlswire,test_tlsprobe_fake,
      test_tlsprobe_openssl,test_certs,test_ssh,test_ipguard,test_fingerprint,test_live_network}.py [A]
tests/code/{__init__,conftest,test_rules_schema,test_strip,test_precision,test_configs,test_keys,
      test_manifests,test_sources}.py [B]
tests/fixtures/code/{python,javascript,java,go,csharp,php,ruby,rust,c,swift,config,manifests}/
      {tp_*,tn_*,expect.toml} [B]
tests/risk/{__init__,test_knowledge,test_endpoint_findings,test_scoring,test_grading,
      test_remediation_select}.py [C]
tests/report/{__init__,test_json,test_html,test_cbom,test_sarif,test_markdown}.py  tests/test_cli.py [C]
tests/web/{__init__,conftest,test_pages,test_scan_flow,test_ssrf,test_upload,test_security_headers_csrf,
      test_ratelimit_cache,test_forms,test_optout,test_health,test_e2e_integration}.py [D]
```

## 2. Phase 0: coordinator pre-work (before builders start)
1. Move `prototype_hrr_probe.py` to `tools/`.
2. Write `pyproject.toml`:
   - hatchling build;
   - `dynamic = ["version"]` read from `pqcheckup/__init__.py`;
   - `requires-python = ">=3.11"`, `license = "Apache-2.0"`, `dependencies = ["cryptography>=49"]`;
   - extras `web` and `dev` as in §0;
   - scripts `pqcheckup = "pqcheckup.cli:main"`, `pqcheckup-web = "pqcheckup.web.app:run"`, `pqcheckup-admin = "pqcheckup.web.admin:main"`;
   - ruff config: per-file-ignores for `tests/**` (S101, S105, S106, S108, S311, S603, S607);
   - pytest config: `testpaths=["tests"]`, markers `network`, `openssl`, `integration`, `addopts = "-ra --strict-markers -m 'not network'"`, `timeout = 120`.
3. Add `LICENSE` (Apache-2.0 text) and `NOTICE` ("Post-Quantum Checkup. Copyright 2026 the Post-Quantum Checkup authors. No third-party rule sets are bundled.").
   - `.gitignore`: `.venv/ build/ pqcheckup-out/ *.db __pycache__/ .pytest_cache/ .ruff_cache/ dist/`.
   - `README.md` sections: What it is · Quickstart (CLI) · Web app (dev) · What we probe · Ethics and opt-out · License.
4. Write `models.py`, `constants.py`, `errors.py` and `serialization.py` **completely** (§3), and `tests/test_contracts.py`:
   - JSON round-trip of every golden file;
   - `HRR_RANDOM == sha256(b"HelloRetryRequest")`;
   - every `TLS_GROUPS` key appears in `PQ_PROBE_GROUPS ∪ classical`;
   - enum values are stable.
5. Write stub files with the exact signatures from §4. Bodies are `raise NotImplementedError`, with docstrings copied from this plan.
6. Write `tests/conftest.py` fixtures:
   - **`openssl_bin`** (session scope). Tries `$PQCHECKUP_OPENSSL`, then `/opt/homebrew/bin/openssl`, then `/usr/local/opt/openssl@3/bin/openssl`, then `which openssl`. Parses `version` and rejects LibreSSL and anything below 3.5. It *skips* the test, or *fails* it when `PQCHECKUP_REQUIRE_OPENSSL=1`.
   - **`free_port`** and **`now`**: `datetime(2026,12,6,12,0,tzinfo=UTC)`.
   - **`golden(name)`**: loads a dataclass via `serialization`.
   - **`fast_options`**: `ScanOptions(timeout_s=2, endpoint_budget_s=20)`.
7. Write `tests/helpers/pki.py`:
   - `make_ca(key="ec-p256")`;
   - `make_cert(ca|None, cn, key=("ec-p256"|"rsa-2048"|"rsa-1024"|"ed25519"|"mldsa65"), sig_hash=("sha256"|"sha1"), not_before, not_after, san)` returning `(cert_pem, key_pem)`.

   ML-DSA-65 self-signed certificates work with pyca 49 (verified).
8. Write `tools/make_golden.py`, which generates `tests/data/golden/`. These are synthetic, contract-shaped instances, not live assertions. Each has an **expected grade** that C and D tests assert:

| File | Modeled on | Key facts | Expected grade |
|---|---|---|---|
| `endpoint_pq_default_legacy.json` | google.com | pq_default, 0x11EC, TLS 1.0/1.1 true, ECDSA leaf | B |
| `endpoint_classical_ssh_pq.json` | github.com + :22 | classical_only, x25519, SSH kex starts with mlkem768x25519-sha256, ssh-rsa offered, ecdh-sha2-nistp256 offered | D |
| `endpoint_pq_default_sucuri.json` | a live Sucuri-fronted apex host (host renamed `sucuri-edge.example`) | pq_default, TLS 1.0/1.1 false, `server: Sucuri/Cloudproxy`, RSA-2048 DigiCert chain | A |
| `endpoint_no_tls13_nginx_ubuntu.json` | synthetic | no_tls13; `Server: nginx/1.18.0 (Ubuntu)` | F |
| `endpoint_apache_openssl30.json` | synthetic | classical_only; `Server: Apache/2.4.58 (Ubuntu) OpenSSL/3.0.13` | D |
| `endpoint_pq_not_preferred_iis.json` | synthetic | pq_supported_not_preferred; `Microsoft-IIS/10.0` | B |
| `endpoint_weak_cert.json` | synthetic | pq_default, RSA-1024 leaf signed with SHA-1 | F |
| `endpoint_inconclusive.json` | synthetic | inconclusive | ? |
| `code_result_mixed.json` | synthetic | committed RSA-1024 private key (prod), JWT RS256, nginx pinned curves, `cryptography` dependency | code grade F |

9. Run `uv venv .venv && uv pip install -e ".[web,dev]" && ruff check . && pytest`. Everything must be green; stubs are never called.
10. If the owner approves commits, make a skeleton commit so builders can use git worktrees. Otherwise all four work in one tree under the strict ownership rules in §10.

## 3. Shared contracts (coordinator-owned)

### 3.1 `pqcheckup/models.py`
Conventions for this block:
- Every `list` or `dict` field defaults to empty (`field(default_factory=...)`).
- Every `X | None` field defaults to `None`.
- Field order keeps the defaults legal.
- Timestamps are ISO-8601 UTC strings ending in `Z`.
- Group codes are ints.
```python
ProgressFn = Callable[[str], None]
class Severity(StrEnum): CRITICAL="critical"; HIGH="high"; MEDIUM="medium"; LOW="low"; INFO="info"
class Confidence(StrEnum): HIGH="high"; MEDIUM="medium"; LOW="low"
class Category(StrEnum): QV_KEX="QV-KEX"; QV_SIG="QV-SIG"; QV_UNK="QV-UNK"; WEAK="WEAK"; PQ="PQ"; SYM="SYM"; SECRET="SECRET"; HYGIENE="HYGIENE"
class Context(StrEnum): ENDPOINT="endpoint"; PROD="prod"; CONFIG="config"; MANIFEST="manifest"; TEST="test"; EXAMPLE="example"; DOCS="docs"; VENDORED="vendored"; GENERATED="generated"; MINIFIED="minified"
class IpPolicy(StrEnum): ANY="any"; PUBLIC_ONLY="public_only"
class ProbeOutcome(StrEnum): HRR="hrr"; SERVER_HELLO="server_hello"; ALERT="alert"; CLOSED="closed"; RESET="reset"; TIMEOUT="timeout"; MALFORMED="malformed"; ERROR="error"; SKIPPED="skipped"
class GroupSupport(StrEnum): SUPPORTED="supported"; NOT_SUPPORTED="not_supported"; INCONCLUSIVE="inconclusive"; NOT_TESTED="not_tested"
class KexStatus(StrEnum): PQ_DEFAULT="pq_default"; PQ_SUPPORTED_NOT_PREFERRED="pq_supported_not_preferred"; PQ_OBSOLETE_ONLY="pq_obsolete_only"; CLASSICAL_ONLY="classical_only"; NO_TLS13="no_tls13"; INCONCLUSIVE="inconclusive"; UNREACHABLE="unreachable"
class Grade(StrEnum): A="A"; B="B"; C="C"; D="D"; F="F"; NOT_GRADED="?"

@dataclass(frozen=True) class TargetSpec: host: str; port: int = 443          # host = IDNA ASCII lower-case (or IP literal, CLI only)
@dataclass(frozen=True) class ResolvedTarget: host: str; ip: str; port: int; all_ips: tuple[str, ...] = ()   # ip = the ONE pinned address
@dataclass class ProbeResult: name: str; outcome: ProbeOutcome; offered_groups: list[int]; key_share_groups: list[int]
    alert: int|None; is_hrr: bool=False; selected_version: int|None; selected_group: int|None; server_share_len: int|None
    cipher_suite: int|None; downgrade_sentinel: bool=False; attempts: int=1; elapsed_ms: int=0; detail: str=""
@dataclass class GroupResult: code: int; name: str; kind: str; support: GroupSupport; probe: ProbeResult|None   # kind: pq_standard|pq_obsolete|pq_draft|classical
@dataclass class TlsVersions: tls1_0: bool|None; tls1_1: bool|None; tls1_2: bool|None; tls1_3: bool|None    # None = inconclusive/not tested
@dataclass class TlsResult: reachable: bool; kex_status: KexStatus; versions: TlsVersions; control: ProbeResult|None
    groups: list[GroupResult]; preference: ProbeResult|None; realistic: ProbeResult|None
    realistic_status: str   # ok|failed|skipped:mlkem-unavailable|skipped:disabled|skipped:no-tls13|skipped:budget
    preferred_group: int|None; preferred_group_name: str|None; legacy_probes: list[ProbeResult]; errors: list[str]
@dataclass class CertInfo: position: int; subject: str; issuer: str; issuer_org: str|None; serial_hex: str
    not_before: str; not_after: str; lifetime_days: int; days_remaining: int
    key_algorithm: str; key_size: int|None; curve: str|None; key_oid: str        # key_algorithm ∈ constants.ALGORITHM_IDS
    signature_algorithm: str; signature_oid: str; signature_hash: str|None
    sha256_fingerprint: str; spki_sha256: str; is_ca: bool; self_signed: bool; san_dns: list[str]
@dataclass class CertResult: trusted: bool|None; hostname_match: bool|None; verify_error: str|None; chain: list[CertInfo]
    chain_source: str; negotiated_protocol: str|None; negotiated_cipher: str|None; error: str|None   # verified|unverified|leaf_only
@dataclass class SshResult: reachable: bool; port: int; banner: str|None; software: str|None; software_version: str|None
    os_hint: str|None; kex_algorithms: list[str]; host_key_algorithms: list[str]; ciphers_c2s: list[str]; macs_c2s: list[str]
    pq_kex: list[str]; pq_kex_first: bool=False; weak_kex: list[str]; weak_host_keys: list[str]; error: str|None
@dataclass class PlatformMatch: key: str; name: str; layer: str; version: str|None; evidence: str; confidence: Confidence
    # layer: cdn|load_balancer|web_server|tls_library|os|ssh_server|hosting ; key ∈ constants.PLATFORM_KEYS
@dataclass class EndpointResult: host: str; port: int; ip: str|None; resolved_ips: list[str]; tls: TlsResult|None
    cert: CertResult|None; ssh: SshResult|None; http_status: int|None; http_headers: dict[str, str]
    platforms: list[PlatformMatch]; scanned_at: str; duration_ms: int; error: str|None
    # http_headers: lower-cased names, values ≤256 chars, ≤40 headers
@dataclass class Location: path: str; line: int|None; column: int|None; end_line: int|None
@dataclass class Finding: id: str; rule_id: str; title: str; category: Category; severity: Severity; confidence: Confidence
    context: Context; target: str; location: Location|None; algorithm: str|None; message: str
    evidence: dict[str, str]; snippet: str|None; remediation_ids: list[str]; deadline_ids: list[str]
    risk_score: int=0; urgent: bool=False; tags: list[str]
    # id = sha256(f"{rule_id}|{target}|{path}|{line}|{evidence_key}")[:16]; target = "host:port" or code root label
@dataclass class KeyMaterial: path: str; line: int|None; kind: str; label: str; algorithm: str|None; key_size: int|None
    curve: str|None; encrypted: bool|None; fingerprint_sha256: str|None; not_after: str|None   # NEVER key bytes
    # kind: private_key|public_key|certificate|csr|keystore|ssh_private_key|ssh_public_key|pgp_private_key
@dataclass class CodeStats: files_seen: int; files_scanned: int; files_skipped: dict[str, int]; bytes_scanned: int
    languages: dict[str, int]; duration_ms: int; truncated: bool=False
@dataclass class CodeScanResult: root_label: str; stats: CodeStats; findings: list[Finding]; key_material: list[KeyMaterial]
    manifests: list[str]; skipped_entries: list[str]; errors: list[str]   # skipped_entries: "path: reason", ≤200
@dataclass(frozen=True) class ScanOptions:
    tls_port: int=443; ssh: bool=False; ssh_port: int=22; timeout_s: float=6.0; endpoint_budget_s: float=45.0
    max_parallel: int=4; ip_policy: IpPolicy=IpPolicy.ANY; realistic_probe: bool=True; ca_file: str|None=None
    user_agent: str=constants.DEFAULT_USER_AGENT; ssh_ident: str=constants.DEFAULT_SSH_IDENT
    shelf_life_years: float|None=None; horizon_year: int=2030; frameworks: tuple[str, ...]=("all",)
    include_snippets: bool=True; code_exclude: tuple[str, ...]=(); code_deadline_s: float|None=None
@dataclass class GradeCap: id: str; grade: Grade; reason: str
@dataclass class GradeResult: grade: Grade; base: Grade|None; caps: list[GradeCap]; reasons: list[str]
@dataclass class TopAction: remediation_id: str; title: str; finding_count: int; max_risk: int
@dataclass class Summary: overall_grade: Grade; headline: str; top_actions: list[TopAction]
    domain_grades: dict[str, GradeResult]; code_grade: GradeResult|None; counts: dict[str, int]
@dataclass class DeadlineView: id: str; framework: str; jurisdiction: str; title: str; date: str; date_text: str
    days_remaining: int; requirement: str; applies_to: str; verification: str; label: str
    sources: list[dict[str, str]]; finding_ids: list[str]     # verification primary|secondary; label ""|"reported"
@dataclass class RemediationView: id: str; title: str; platforms: list[str]; verification: str; effort: str
    steps: list[str]; config: str|None; config_lang: str|None; config_verification: str|None; verify: list[str]
    pitfalls: list[str]; sources: list[dict[str, str]]; finding_ids: list[str]; reviewed: str   # verification V|S
@dataclass class ToolInfo: name: str; version: str; knowledge_reviewed: str
@dataclass class Report: report_schema_version: str; tool: ToolInfo; scan_id: str; generated_at: str; options: ScanOptions
    summary: Summary; endpoints: list[EndpointResult]; code: CodeScanResult|None; findings: list[Finding]
    deadlines: list[DeadlineView]; remediations: list[RemediationView]; methodology: dict[str, object]
```

### 3.2 `pqcheckup/constants.py` (values come from the notes, the prototype, or observation)
```python
VERSION = "0.1.0"; DEFAULT_USER_AGENT = f"pqcheckup/{VERSION} (post-quantum readiness check)"
DEFAULT_SSH_IDENT = f"SSH-2.0-pqcheckup_{VERSION}"; PROJECT_URL = ""   # set when the public repo exists
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
TLS_GROUPS = {0x001D:("x25519","classical"), 0x0017:("secp256r1","classical"), 0x0018:("secp384r1","classical"),
  0x0019:("secp521r1","classical"), 0x001E:("x448","classical"), 0x0100:("ffdhe2048","classical"), 0x0101:("ffdhe3072","classical"),
  0x11EC:("X25519MLKEM768","pq_standard"), 0x11EB:("SecP256r1MLKEM768","pq_standard"), 0x11ED:("SecP384r1MLKEM1024","pq_standard"),
  0x0200:("MLKEM512","pq_standard"), 0x0201:("MLKEM768","pq_standard"), 0x0202:("MLKEM1024","pq_standard"),
  0x11E9:("SecP256r1MLKEM512","pq_draft"), 0x11EA:("MLKEM512X25519","pq_draft"), 0x11EE:("curveSM2MLKEM768","pq_draft"),
  0x11EF:("MLKEM1024X448","pq_draft"), 0x6399:("X25519Kyber768Draft00","pq_obsolete"), 0x639A:("SecP256r1Kyber768Draft00","pq_obsolete")}
PQ_PROBE_GROUPS = (0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202, 0x6399, 0x639A)
CONTROL_GROUPS = (0x001D, 0x0017); PREFERENCE_PROBE_GROUPS = (0x11EC, 0x001D); REALISTIC_PROBE_GROUPS = (0x11EC, 0x001D, 0x0017)
TLS13_CIPHER_SUITES = (0x1301, 0x1302, 0x1303)
TLS13_SIG_ALGS = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807)   # == prototype bytes
LEGACY_CIPHER_SUITES = (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014,
  0x009C, 0x009D, 0x002F, 0x0035, 0x00FF)   # coordinator verifies against `openssl ciphers -V`
ALERTS = {40:"handshake_failure", 47:"illegal_parameter", 70:"protocol_version", 71:"insufficient_security",
  86:"inappropriate_fallback", 109:"missing_extension", 112:"unrecognized_name"}; GROUP_REJECT_ALERTS = frozenset({40, 71})
DOWNGRADE_TLS12 = b"DOWNGRD\x01"; DOWNGRADE_TLS11 = b"DOWNGRD\x00"
SSH_PQ_KEX = frozenset({"mlkem768x25519-sha256","mlkem768nistp256-sha256","mlkem1024nistp384-sha384","sntrup761x25519-sha512",
  "sntrup761x25519-sha512@openssh.com","mlkem512-sha256","mlkem768-sha256","mlkem1024-sha384"})
SSH_PSEUDO_KEX = frozenset({"ext-info-s","ext-info-c","kex-strict-s-v00@openssh.com","kex-strict-c-v00@openssh.com"})
SSH_WEAK_KEX_HIGH = frozenset({"diffie-hellman-group1-sha1","diffie-hellman-group-exchange-sha1","rsa1024-sha1"})
SSH_WEAK_KEX_MEDIUM = frozenset({"diffie-hellman-group14-sha1"}); SSH_PQ_HOSTKEY_PREFIX = "ssh-mldsa"
SSH_WEAK_HOSTKEY_HIGH = frozenset({"ssh-dss"}); SSH_WEAK_HOSTKEY_MEDIUM = frozenset({"ssh-rsa"})
KEY_OIDS = {"1.2.840.113549.1.1.1":"RSA", "1.2.840.10045.2.1":"EC", "1.2.840.10040.4.1":"DSA", "1.2.840.10046.2.1":"DH",
  "1.3.101.110":"X25519", "1.3.101.111":"X448", "1.3.101.112":"Ed25519", "1.3.101.113":"Ed448",
  "2.16.840.1.101.3.4.3.17":"ML-DSA-44", "2.16.840.1.101.3.4.3.18":"ML-DSA-65", "2.16.840.1.101.3.4.3.19":"ML-DSA-87",
  "2.16.840.1.101.3.4.4.1":"ML-KEM-512", "2.16.840.1.101.3.4.4.2":"ML-KEM-768", "2.16.840.1.101.3.4.4.3":"ML-KEM-1024"}
  # + SLH-DSA 2.16.840.1.101.3.4.3.20–.31 and .35–.46 → "SLH-DSA"; composite 1.3.6.1.5.5.7.6.37–.54 → "Composite-ML-DSA"
SIG_HASH_OIDS = {"1.2.840.113549.1.1.4":"MD5", "1.2.840.113549.1.1.5":"SHA-1", "1.2.840.113549.1.1.11":"SHA-256",
  "1.2.840.113549.1.1.12":"SHA-384", "1.2.840.10045.4.3.2":"SHA-256", "1.2.840.10045.4.3.3":"SHA-384"}
CURVE_OIDS = {"1.2.840.10045.3.1.7":"P-256", "1.3.132.0.34":"P-384", "1.3.132.0.35":"P-521", "1.3.132.0.10":"secp256k1"}
PLATFORM_KEYS = ("cloudflare","fastly","akamai","cloudfront","aws_elb","aws_apigw","azure_front_door","gcp_lb",
  "google_frontend","vercel","sucuri","github","litespeed","nginx","apache","iis","caddy","traefik","envoy","haproxy",
  "openssl","ubuntu","debian","rhel","amazon_linux","alpine","windows","openssh","dropbear","macos")
ALGORITHM_IDS = ("RSA","DSA","DH","ECDH","ECDSA","Ed25519","Ed448","X25519","X448","secp256k1","ML-KEM-512","ML-KEM-768",
  "ML-KEM-1024","ML-DSA-44","ML-DSA-65","ML-DSA-87","SLH-DSA","Composite-ML-DSA","X25519MLKEM768","SecP256r1MLKEM768",
  "SecP384r1MLKEM1024","X-Wing","Kyber-prestandard","Dilithium-prestandard","SPHINCS+-prestandard","FN-DSA","LMS","XMSS",
  "AES-128","AES-256","AES","AES-ECB","ChaCha20-Poly1305","3DES","DES","RC4","RC2","Blowfish","MD4","MD5","SHA-1",
  "SHA-224","SHA-256","SHA-384","SHA-512","SHA-3","RIPEMD-160","HMAC-MD5","HMAC-SHA1","SSLv3","TLS1.0","TLS1.1",
  "JWT-none","UNKNOWN-ASYM")
REMEDIATION_IDS = ("tls.generic_hybrid","tls.enable_tls13","tls.disable_legacy_versions","openssl.upgrade_35","nginx.hybrid",
  "apache.hybrid","haproxy.hybrid","caddy.hybrid","traefik.hybrid","envoy.hybrid","iis.hybrid","cloudflare.pq",
  "fastly.origin_pq","akamai.origin_pq","aws.elb_pq_policy","aws.apigw_pq_policy","aws.cloudfront_pq","gcp.lb_pq",
  "azure.frontdoor_pq","vercel.pq","provider.ask_pq","distro.ubuntu","distro.debian","distro.rhel","distro.amazon_linux",
  "distro.alpine","cert.no_public_pq_yet","cert.replace_weak","cert.fix_invalid","openssh.pq_kex","openssh.remove_weak",
  "macos.ssh_client_pq_first","dropbear.upgrade","code.python.pyca_pq","code.python.ssl_groups","code.go.curve_preferences",
  "code.java.named_groups","code.node.tls_groups","code.dotnet.pq","code.rust.rustls_pq","code.swift.cryptokit_pq",
  "code.jwt.alg_agility","code.kex_to_mlkem","code.replace_weak_primitive","code.rsa_min_size","code.private_key_committed",
  "config.openssl_cnf_groups")
FRAMEWORKS = ("sama","pci","dora","eu","us-fed","uk","ca","au","cnsa")
OUTPUT_FORMATS = ("html","json","cbom","sarif","md")
OUTPUT_FILENAMES = {"html":"pqcheckup-report.html","json":"pqcheckup-report.json","cbom":"pqcheckup-cbom.json",
  "sarif":"pqcheckup-results.sarif","md":"pqcheckup-summary.md"}
SEVERITY_ORDER = ("info","low","medium","high","critical"); GRADE_ORDER = ("A","B","C","D","F")
```

### 3.3 `errors.py` and `serialization.py`
- **`errors.py`:**
  - Base class: `PqcheckupError`.
  - Subclasses: `InvalidTarget`, `ResolutionError`, `BlockedAddress(host, ip, reason)`, `ArchiveRejected(reason)`, `RuleError`, `KnowledgeError`.
- **`serialization.py`:**
  - `to_jsonable(obj)`: dataclasses become dicts, StrEnums their values, tuples become lists.
  - `from_dict(cls, data)`: recursive, based on `typing.get_type_hints`; handles `X|None`, `list[...]`, `dict[str, X]`, `tuple[...]`, StrEnum and nested dataclasses.
  - `dumps(obj, indent=2)`.
  - Loaders: `load_report`, `load_endpoint`, `load_code_result`.

## 4. Public API and module interfaces (stub signatures created in Phase 0)
```python
# pqcheckup/api.py [C] — re-exported from pqcheckup/__init__.py
def scan(domains: Sequence[str] = (), *, code_path: str | PathLike[str] | None = None,
         options: ScanOptions = ScanOptions(), progress: ProgressFn | None = None) -> Report
def scan_endpoints(targets: Sequence[TargetSpec], options: ScanOptions, progress: ProgressFn | None = None) -> list[EndpointResult]
def scan_code_path(path: str | PathLike[str], options: ScanOptions, progress: ProgressFn | None = None) -> CodeScanResult
def build_report(endpoints: Sequence[EndpointResult], code: CodeScanResult | None, options: ScanOptions, *,
                 scan_id: str | None = None, now: datetime | None = None) -> Report
def render(report: Report, fmt: str) -> str                                  # fmt ∈ OUTPUT_FORMATS
def write_outputs(report: Report, formats: Sequence[str], out_dir: str | PathLike[str]) -> dict[str, Path]
# pqcheckup/net/scan.py [A]
def parse_target(text: str, *, default_port: int = 443, allow_ip: bool = True) -> TargetSpec   # accepts host, host:port, URL
def scan_endpoint(spec: TargetSpec, options: ScanOptions, progress: ProgressFn | None = None) -> EndpointResult  # never raises on network errors
def scan_endpoints(specs: Sequence[TargetSpec], options: ScanOptions, progress: ProgressFn | None = None) -> list[EndpointResult]
# pqcheckup/net/ipguard.py, resolve.py, connect.py [A]
def forbidden_reason(ip: IPv4Address | IPv6Address) -> str | None
def resolve(host: str, port: int, policy: IpPolicy, timeout_s: float) -> ResolvedTarget        # ResolutionError | BlockedAddress
def open_tcp(target: ResolvedTarget, timeout_s: float, policy: IpPolicy, *, port: int | None = None) -> socket.socket
def fetch_https_text(host: str, path: str, options: ScanOptions, *, max_bytes: int = 4096) -> tuple[int, str]  # IP-pinned, no redirects (web opt-out)
# pqcheckup/code/sources.py [B]
@dataclass(frozen=True) class SourceFile: rel_path: str; size: int; read: Callable[[], bytes]
@dataclass(frozen=True) class ZipLimits: max_entries: int = 20_000; max_total_bytes: int = 200 * 2**20
    max_file_bytes: int = 5 * 2**20; max_ratio: int = 100
class CodeSource(Protocol):            # context manager
    label: str; skipped: list[str]
    def iter_files(self) -> Iterator[SourceFile]: ...
def open_directory(path: str | PathLike[str], *, exclude: Sequence[str] = ()) -> CodeSource
def open_zip(path: str | PathLike[str], *, limits: ZipLimits = ZipLimits(), exclude: Sequence[str] = (),
             label: str = "upload.zip") -> CodeSource                             # raises ArchiveRejected
# pqcheckup/code/engine.py [B]
def scan_code(source: CodeSource, options: ScanOptions, progress: ProgressFn | None = None) -> CodeScanResult
# pqcheckup/risk/grading.py [C] — RUBRIC_* are list[dict] rendered by HTML report and web /about (single source of truth)
RUBRIC_BASE: list[dict]; RUBRIC_CAPS: list[dict]; RUBRIC_CODE: list[dict]
def grade_endpoint(ep: EndpointResult, findings: Sequence[Finding]) -> GradeResult
def grade_code(findings: Sequence[Finding]) -> GradeResult
def overall_grade(grades: Iterable[Grade]) -> Grade
# pqcheckup/risk/engine.py [C]:  def build_report(...)  (same signature as api.build_report)
# pqcheckup/report/__init__.py [C]
def render(report: Report, fmt: str) -> str
def render_html(report: Report, *, standalone: bool = True) -> str        # standalone=False → body fragment, no <style>
# pqcheckup/web/app.py [D]
def create_app(settings: Settings | None = None, *, scanner: ScannerPort | None = None) -> FastAPI
def run(argv: Sequence[str] | None = None) -> None                         # parses --host/--port, runs uvicorn
# pqcheckup/web/jobs.py [D]
class ScannerPort(Protocol):           # default impl delegates to pqcheckup.api; tests inject a golden-data fake
    def scan_endpoint(self, spec: TargetSpec, options: ScanOptions, progress: ProgressFn | None) -> EndpointResult: ...
    def scan_code(self, source: CodeSource, options: ScanOptions, progress: ProgressFn | None) -> CodeScanResult: ...
    def build_report(self, endpoints, code, options, *, scan_id: str) -> Report: ...
```

## 5. Workstream A: network scanners

### 5.1 SSRF guard and connections (`ipguard.py`, `resolve.py`, `connect.py`)
```
resolve(host, port, policy, timeout_s):
  1. IP literal → ips=[it]; else socket.getaddrinfo(host, port, type=SOCK_STREAM) in a worker thread,
     wait ≤ timeout_s → ResolutionError("DNS timeout"); no addresses → ResolutionError
  2. if policy == PUBLIC_ONLY: EVERY resolved ip must pass forbidden_reason() — any failure → BlockedAddress
  3. pin = first IPv4 else first IPv6 → ResolvedTarget(host, pin, port, all_ips)
forbidden_reason(ip) returns a reason string when:
  IPv6: ipv4_mapped ("ipv4-mapped"), in 64:ff9b::/96 or 64:ff9b:1::/48 ("nat64"), 2002::/16 ("6to4"), 2001::/32 ("teredo")
  in EXTRA_BLOCKED: 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 169.254.0.0/16 (incl. 169.254.169.254 metadata), 168.63.129.16/32,
     192.0.0.0/24, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255/32, ::/128, ::1/128, fc00::/7 (ULA),
     fe80::/10, ff00::/8, fd00:ec2::254/128
  any of ip.is_private / is_loopback / is_link_local / is_multicast / is_reserved / is_unspecified / not is_global
open_tcp(target, timeout_s, policy, port=None):
  re-check forbidden_reason(target.ip) under PUBLIC_ONLY (defence in depth); NEVER resolves names;
  socket.create_connection((target.ip, port or target.port), timeout=timeout_s)
```
Rules:
- Every socket in `pqcheckup.net` goes through `open_tcp`.
- SNI and the `Host` header use `target.host`.
- No redirects are ever followed.
- The SSH probe reuses the same pinned IP.
- Pinning one IP for the whole scan defeats DNS rebinding.
- Ports are enforced by callers: the web app allows only 443 and 8443 for TLS and 22 for SSH.

### 5.2 TLS wire format (`tlswire.py`)
- **`build_client_hello_tls13(host, groups, key_shares=None, *, rng=os.urandom) -> bytes`.** Reproduces the prototype's layout exactly:
  - record `16 03 01`; legacy_version `0303`; 32-byte random; 32-byte session id;
  - `TLS13_CIPHER_SUITES`; null compression;
  - extensions in this order: SNI, supported_versions {0304}, supported_groups, key_share (empty, or the given shares in `groups` order), signature_algorithms (`TLS13_SIG_ALGS`), psk_key_exchange_modes.
  - **Test:** with a patched RNG, the output is byte-identical to `tools/prototype_hrr_probe.client_hello`.
- **`build_client_hello_legacy(host, version, *, rng)`:**
  - legacy_version 0x0301, 0x0302 or 0x0303; `LEGACY_CIPHER_SUITES`;
  - SNI, supported_groups (x25519, secp256r1, secp384r1), ec_point_formats `{0}`, and signature_algorithms for 0x0303 only;
  - no supported_versions extension.
- **`read_server_flight(sock, timeout_s, max_bytes=65536) -> bytes`.** Reassembles records until the first complete handshake message or an alert.
  - Content types other than 0x15 or 0x16 give `MALFORMED` with detail "not TLS".
- **`parse_server_response(data) -> ProbeResult` fields:**
  - HRR detection by `HRR_RANDOM`;
  - `selected_version` from supported_versions (43), otherwise ServerHello.version;
  - `selected_group` from key_share (51): 2 bytes in an HRR, entry group in a ServerHello;
  - `server_share_len`; cipher suite;
  - the downgrade sentinel in the last 8 bytes of random;
  - alert description for alerts.
  - Malformed input never raises outside `tlswire`; it becomes `MALFORMED`.

### 5.3 Probe sequence (`tlsprobe.py`, `mlkem_share.py`)

| # | Probe | ClientHello | Interpretation |
|---|---|---|---|
| 1 | `control:x25519` | TLS 1.3 only, groups [0x001D], empty key_share | HRR → TLS 1.3 confirmed. Alert 70 → TLS 1.3 refused. Otherwise go to #2 |
| 2 | `control:secp256r1` | Same, [0x0017] | Runs only if #1 was not an HRR |
| 3–5 | `version:tls1.2/1.1/1.0` | Legacy hello | ServerHello.version == offered → True. Alert 40/70/71 or a lower version → False. Otherwise None. Record the DOWNGRD sentinel on 1.2 |
| 6–13 | `group:0x....` × `PQ_PROBE_GROUPS` | TLS 1.3 only, [code], empty key_share | HRR naming that code → SUPPORTED. Alert 40/71 with the control OK → NOT_SUPPORTED. Anything else → retry once → INCONCLUSIVE. NOT_TESTED if TLS 1.3 is unconfirmed |
| 14 | `preference` | `PREFERENCE_PROBE_GROUPS`, empty key_share | The HRR's selected_group is the server's choice (prototype-verified to match Chrome) |
| 15 | `realistic` (only if `mlkem_available()` and the option is on) | `REALISTIC_PROBE_GROUPS`; shares 0x11EC = ML-KEM-768 encapsulation key (1184 B, pyca `public_bytes_raw()`) ‖ X25519 public key (32 B) = 1216 B, plus 0x001D (32 B) | ServerHello group plus server share length (1120 B expected for 0x11EC) = what a modern client gets. An HRR is recorded. Timeout, RST or close twice → `failed` |
| 16–17 | certificate | Python `ssl`, default verification, then `CERT_NONE` if verification fails | §5.4 |
| 18 | headers | Python `ssl` (`CERT_NONE`) sending `HEAD / HTTP/1.1` with Host and User-Agent, `Connection: close`; read headers ≤ 16 KB | Fingerprints (§5.6) |
| 19 | ssh (opt-in) | TCP to `ssh_port` on the pinned IP | §5.5 |

**Scheduling:**
- At most `max_parallel` (4) connections at once, with 50 ms between connection starts.
- Probes 3–13 run after #1/#2 resolve.
- Each probe's timeout is `min(timeout_s, budget remaining)`. When the budget is spent, remaining probes are `SKIPPED`.
- Only non-alert failures are retried, once, after 300 ms.

**`classify_kex_status(tls)`** (pure function):
```
if not reachable → UNREACHABLE
tls13 = control.is_hrr or any(g.probe and g.probe.is_hrr for g in groups)
if any(g.kind=="pq_standard" and g.support==SUPPORTED):
    return PQ_DEFAULT if preferred_group is a pq_standard code else PQ_SUPPORTED_NOT_PREFERRED
if not tls13:
    return NO_TLS13 if (control.alert==70 or (control.outcome==ALERT and versions.tls1_2 and not tls12_sentinel)) else INCONCLUSIVE
if any(g.kind=="pq_standard" and g.support==INCONCLUSIVE) → INCONCLUSIVE
if any(g.kind=="pq_obsolete" and g.support==SUPPORTED) → PQ_OBSOLETE_ONLY
return CLASSICAL_ONLY
preferred_group = realistic.selected_group if realistic_status=="ok" else (preference.selected_group if preference.is_hrr else None)
```

### 5.4 Certificates (`certs.py`)
- **`fetch_chain(target, host, options) -> CertResult`:**
  1. Open a verified connection (`ssl.create_default_context()`, plus `options.ca_file` if set) on the pinned IP with SNI = host.
  2. On success: `trusted=True`, `hostname_match=True`, chain from `get_verified_chain()` (Python 3.13+, otherwise the leaf only).
  3. On `SSLCertVerificationError`: record `verify_error`; set `hostname_match=False` if the message contains "Hostname mismatch"; reconnect with `CERT_NONE` and read `get_unverified_chain()` (3.13+, otherwise the leaf only).
  4. Record the negotiated protocol and cipher.
- **`describe_certificate(der, position, now)`** (pure function):
  - OIDs from `cert.public_key_algorithm_oid` and `cert.signature_algorithm_oid` (both present in pyca 49), mapped through `KEY_OIDS`, `SIG_HASH_OIDS` and `CURVE_OIDS`.
  - RSA `key_size`; EC curve mapped to `ECDSA` + P-256 etc.
  - `self_signed` when issuer == subject.
  - Fingerprints: SHA-256 of the DER, and of the SPKI DER.

### 5.5 SSH (`ssh.py`)
- **`scan_ssh(target, options) -> SshResult`:**
  1. Connect and read at most 20 lines, each 255 bytes or less, until one starts with `SSH-`.
  2. Send `options.ssh_ident + "\r\n"`.
  3. Read 5 bytes: `uint32 packet_length` (require 5–35,000) and `padding_length`. Read the remainder; the payload must start with 20.
  4. `parse_kexinit(payload)` gives the 10 name-lists (cookie skipped). Close **without** sending our own KEXINIT.
- **`parse_banner(line)`:**
  - `OpenSSH_(\d+\.\d+)(p\d+)?` → openssh plus version;
  - `dropbear_(\S+)` → dropbear;
  - `Ubuntu-` / `Debian-` in the comment → os_hint;
  - anything else → software=None (e.g. github's `SSH-2.0-91c8027f`).
- **Classification.** Pseudo-kex names are dropped. Then:
  - `pq_kex` = names in `SSH_PQ_KEX`;
  - `pq_kex_first` = whether the first non-pseudo entry is PQ;
  - `weak_kex` from the `SSH_WEAK_KEX_*` sets;
  - `weak_host_keys` from the `SSH_WEAK_HOSTKEY_*` sets.

### 5.6 Fingerprints (`fingerprint.py` + `knowledge/fingerprints.toml`)
Schema, one table per rule:
```toml
[[rule]]
id = "hdr-server-cloudflare"; platform = "cloudflare"; layer = "cdn"
source = "header"; field = "server"; pattern = '^cloudflare$'; confidence = "high"
observed = "2026-12-06 cloudflare.com"
```
- `source` is one of `header`, `cert_issuer_org` or `ssh_banner`. An optional named group `(?P<version>...)` captures the version.
- **Seed rules:**
  - Observed: `cloudflare` and `cf-ray` → cloudflare; `Sucuri/Cloudproxy` → sucuri; `gws` → google_frontend; `github.com` → github.
  - Convention: `nginx/<v>` and `openresty` → nginx; `Apache/<v> (<OS>) OpenSSL/<v>` → apache + ubuntu/debian/rhel + openssl(version); `Microsoft-IIS/<v>` → iis; `awselb/2.0` → aws_elb; `x-amz-cf-id` or `via: ... CloudFront` → cloudfront; `x-azure-ref` → azure_front_door; `x-vercel-id` → vercel; `Caddy`, `envoy`, `AkamaiGHost` and `LiteSpeed` → their keys; `via: 1.1 google` → gcp_lb.
  - Low confidence: certificate issuer O=Amazon → aws_elb.
- **`detect_platforms(headers, cert, ssh) -> list[PlatformMatch]`** is pure and deduplicated by key, keeping the highest confidence.

## 6. Workstream B: code scanner

### 6.1 Pipeline (`engine.scan_code`)
1. **`sources`:** yield files.
   - Skip directories entirely: `.git`, `node_modules`, `.venv`, `venv`, `site-packages`, `__pycache__`, `.tox`, `Pods`, `Carthage`, `.gradle`, `target`, `build`, `dist`, `.next`.
   - Skip prose: `*.md`, `*.rst`, `*.txt` except `requirements*.txt`.
   - Skip files over 2 MB, and binaries (a NUL byte in the first 8 KB), except key and keystore extensions.
2. **`classify`:** language by extension:

   | Language | Extensions |
   |---|---|
   | python | `.py` |
   | javascript | `.js .mjs .cjs .jsx .ts .tsx .mts .cts` |
   | java | `.java .kt .kts` |
   | go | `.go` |
   | csharp | `.cs` |
   | php | `.php` |
   | ruby | `.rb` |
   | rust | `.rs` |
   | c | `.c .h .cc .cpp .cxx .hpp .hh` |
   | swift | `.swift .m .mm` |

   Then the context:

   | Context | Matching paths or files |
   |---|---|
   | TEST | `test(s)/`, `__tests__/`, `spec/`, `testdata/`, `fixtures/`, `src/test/`, `*_test.go`, `test_*.py`, `*_test.py`, `*.spec.*`, `*.test.*` |
   | EXAMPLE | `examples?/`, `samples?/`, `demo/` |
   | VENDORED | `vendor/`, `third_party/`, `third-party/`, `external/` |
   | GENERATED | `*.pb.go`, `*_pb2.py`, or a "Code generated ... DO NOT EDIT" header |
   | MINIFIED | `*.min.js`, or any line over 5,000 characters |
   | DOCS | `docs/` |
   | CONFIG | config files |
   | MANIFEST | manifests |
   | PROD | everything else |
3. **Prefilter:** skip the file unless the lower-cased content contains at least one of the language's rule `keywords`.
4. **`strip.strip_comments(text, lang)`:** a state machine that blanks comments while keeping newlines and string literals intact.
   - It tracks `'…'`, `"…"`, `` `…` ``, Python triple quotes, Rust `r#"…"#` and C# `@"…"`.
   - Comment syntaxes: `//`, `/* */` (nested for Rust and Swift), `#` (Python, Ruby, PHP), `=begin`/`=end`.
   - A `//` inside `"https://…"` is not a comment.
   - Lines over 5,000 characters are blanked.
5. **Match:** `re.finditer` over the stripped text; line = count of newlines before the match + 1. Run `extract`, then the `when` overrides in order. If no `requires_any` pattern is present in the file, confidence drops one level.
6. **Context adjustment:** in non-PROD/CONFIG/MANIFEST contexts, severity is capped at LOW, except SECRET, which becomes MEDIUM.
7. **Dedupe and limits:** dedupe on (rule_id, path, line). `snippet` = the stripped line (≤200 chars) only when `options.include_snippets`. The `code_deadline_s` deadline is checked between files and sets `stats.truncated=True`.

### 6.2 TOML rule schema (`pqcheckup/rules/**/*.toml`; loaded with `tomllib` and validated by `rules.load_rules`)

**Top-level key:** `schema_version = 1`.

**Code rules (`[[rule]]`)**

| Key | Required? | Values |
|---|---|---|
| `id` | yes | unique, `^[A-Z0-9-]+$` |
| `title` | yes | |
| `languages` | yes | list |
| `category` | yes | a Category value |
| `severity` | yes | |
| `confidence` | yes | |
| `algorithm` | yes | must be in `ALGORITHM_IDS` |
| `keywords` | yes | lower-case substrings |
| `patterns` | yes | regex list |
| `message` | yes | plain language |
| `remediation` | yes | list; every id must be in `REMEDIATION_IDS` |
| `requires_any` | optional | file-level evidence regexes |
| `references` | optional | URLs |
| `[[rule.extract]]` | optional | `name`, `type` (`int` or `str`), `source` (a named group of the pattern, or the whole match), `patterns`; the first match wins |
| `[[rule.when]]` | optional | `condition`, plus overrides for `severity`, `category` and `message` (which may use `{capture}`) |

**`condition` grammar** (parsed without `eval`): `NAME (<|<=|>|>=|==|!=) INT` · `NAME in ['a','b']` · `NAME matches '<regex>'`.

**ReDoS lint** (enforced by `test_rules_schema`): no `.*`, `.+`, unbounded negated classes (`[^x]*`, `[^x]+`) or nested quantified groups. Use bounded `{0,N}` repetition.

**Config rules (`kind = "config"`)** add:
- `config_types`: any of `nginx`, `apache`, `haproxy`, `ssh`, `openssl`, `terraform`;
- `directive`, plus optional `arg0`;
- `check`: one of `list_lacks_all`, `list_contains_any`, `value_matches`, `int_lt`, `missing_in_block`;
- `tokens`, `split` (regex), `strip_chars`, `ignore_values`, `block` (Terraform resource type).

**Three example rules:**
```toml
[[rule]]
id = "PY-RSA-KEYGEN"
title = "RSA key generation (pyca/cryptography)"
languages = ["python"]
category = "QV-UNK"
severity = "medium"
confidence = "high"
algorithm = "RSA"
keywords = ["generate_private_key"]
requires_any = ['from\s{1,5}cryptography\.hazmat\.primitives\.asymmetric\s{1,5}import\s[^\n]{0,200}\brsa\b', 'asymmetric\.rsa\b']
patterns = ['\brsa\.generate_private_key\s{0,5}\((?P<args>[^)]{0,300})\)']
message = "RSA keys can be broken by a future quantum computer (Shor's algorithm). Plan a move to ML-KEM for encryption or ML-DSA for signatures."
remediation = ["code.python.pyca_pq", "code.rsa_min_size"]
references = ["https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/"]
[[rule.extract]]
name = "key_size"
type = "int"
source = "args"
patterns = ['key_size\s{0,3}=\s{0,3}(\d{3,5})', '^\s{0,5}[^,=]{1,60},\s{0,5}(\d{3,5})\b']
[[rule.when]]
condition = "key_size < 2048"
severity = "critical"
category = "WEAK"
message = "RSA-{key_size} is too small to be safe even today. Use at least 2048 bits now, then plan the move to ML-KEM/ML-DSA."

[[rule]]
id = "JV-CIPHER-RSA"            # symmetric ECB is a separate rule (JV-CIPHER-ECB) whose pattern requires AES|DES|DESede|Blowfish,
title = "RSA encryption via JCA Cipher"   # so "RSA/ECB/OAEP..." never raises an ECB finding
languages = ["java"]
category = "QV-KEX"
severity = "high"
confidence = "high"
algorithm = "RSA"
keywords = ["cipher.getinstance"]
patterns = ['\bCipher\.getInstance\s{0,5}\(\s{0,5}"(?P<transform>RSA(?:/[A-Za-z0-9-]{1,40}){0,2})"']
message = "RSA encryption protects data that can be recorded now and decrypted later by a quantum computer (harvest now, decrypt later)."
remediation = ["code.kex_to_mlkem"]
[[rule.when]]
condition = "transform matches '(?i)/NoPadding$'"
severity = "critical"
category = "WEAK"
message = "RSA without padding is insecure today, before any quantum computer."

[[rule]]
id = "CFG-NGINX-CURVE-NO-PQ"
kind = "config"
config_types = ["nginx"]
title = "nginx pins a classical-only key-exchange list"
category = "QV-KEX"
severity = "high"
confidence = "high"
algorithm = "X25519"
directive = "ssl_ecdh_curve"
check = "list_lacks_all"
split = '[:/,\s]{1,5}'
strip_chars = "?*"
ignore_values = ["auto"]
tokens = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
message = "This line replaces OpenSSL's default group list and removes hybrid post-quantum key exchange, even on OpenSSL 3.5+."
remediation = ["nginx.hybrid", "openssl.upgrade_35"]
```

**Minimum rule counts:**

| Rule set | Minimum |
|---|---|
| python | 14 |
| javascript | 12 |
| java | 12 |
| go | 10 |
| c | 10 |
| csharp | 8 |
| php | 7 |
| rust | 7 |
| ruby | 6 |
| swift | 6 |
| config (in total) | 22 |

Rule content follows `code_scanning_rules.md` Q1–Q3, written in our own words. Pre-standard PQ (Kyber, Dilithium, `org.bouncycastle.pqc.*`) is reported as PQ with the message "update to FIPS 203/204 names".

### 6.3 Config parsers (`configs.py`)
Each parser returns `ConfigDirective(path, line, block, name, args)`:
- **nginx:** tokenizer handling `;`, `{`, `}`, quotes and `#`.
- **Apache and HAProxy:** line-based.
- **ssh:** `Keyword value` lines; also covers `crypto.conf` and `ssh_config.d/*`.
- **openssl.cnf:** INI-style sections.
- **Terraform:** regex blocks for `resource "aws_lb_listener"`, `aws_api_gateway_domain_name`, `aws_cloudfront_distribution` and `tls_private_key`.

Required config rules include:
- `CFG-SSH-KEX-NO-PQ`, `CFG-SSH-KEX-CLASSICAL-FIRST` (a `^` list whose first entry is not PQ; Apple's `KexAlgorithms ^ecdh-sha2-nistp256` → QV-KEX medium, remediation `macos.ssh_client_pq_first`), `CFG-SSH-DSS`, `CFG-SSH-RSA-SHA1`, `CFG-SSH-WEAK-KEX`;
- `CFG-NGINX-GROUPS-NO-PQ` (`ssl_conf_command Groups`), `CFG-NGINX-LEGACY-PROTOCOL`, `CFG-APACHE-GROUPS-NO-PQ`, `CFG-HAPROXY-CURVES-NO-PQ`;
- `CFG-OPENSSL-GROUPS-NO-PQ`, `CFG-OPENSSL-MINPROTOCOL`, `CFG-OPENSSL-REQ-WEAK`;
- `CFG-TF-ALB-DEFAULT-POLICY` (HTTPS/TLS listener without `ssl_policy`, which defaults to `ELBSecurityPolicy-2016-08`), `CFG-TF-ALB-NO-PQ`, `CFG-TF-APIGW-NO-PQ`, `CFG-TF-TLS-KEY-RSA-SMALL`.

### 6.4 Keys and certificates (`keys.py`; never output key bytes)
**Detection:** PEM labels; DER (`30 82`); JKS magic `FEEDFEED` and JCEKS `CECECECE`; `.p12`/`.pfx`; `openssh-key-v1` (the key type is read from the public section without the passphrase); PuTTY headers; `ssh-*` public-key lines.

**Parsing and outputs:**
- Parse with `cryptography`, using `password=None` only. Never guess passwords.
- Keep {path, line, label, algorithm, size or curve, encrypted, SPKI/blob SHA-256, not_after}. Drop the key object immediately.

**Findings:**

| Finding | When | Severity |
|---|---|---|
| `KEY-PRIVATE-COMMITTED` | private key in a non-test path | SECRET critical (medium in test paths) |
| `KEY-PRIVATE-ENCRYPTED` | encrypted private key | SECRET high |
| `KEYSTORE-PRESENT` | keystore found, contents unreadable | SECRET medium |
| `KEY-WEAK` | RSA under 2048 bits, or DSA | critical |
| `KEY-QV` | quantum-vulnerable key | category by algorithm, low |
| `CERT-FILE-WEAK` | certificate signed with SHA-1 or MD5, or RSA under 2048 | critical |
| `CERT-FILE-QV-SIG` | quantum-vulnerable certificate signature | low |
| `KEY-PQ` | ML-DSA, ML-KEM, SLH-DSA or composite key | info |

### 6.5 Manifests (`manifests.py` + `knowledge/packages.toml`)
- **Supported manifests:**
  - JSON: `package.json`, `composer.json`.
  - Line-based: `requirements*.txt`, `go.mod`.
  - `tomllib`: `pyproject.toml`, `Cargo.toml`.
  - `xml.etree`, files ≤ 1 MB: `pom.xml`.
  - Regex: `build.gradle(.kts)`, `Gemfile`, `Podfile`, `Package.swift`.
- **Package entry schema:** `[[package]] ecosystem, name, signal = "qv"|"weak"|"pq", algorithms, note, pq_from_version?`. Seed the list from the code_scanning_rules Q2 table.
- **Findings:**
  - `DEP-QV` (low, medium confidence), `DEP-WEAK` (low), `DEP-PQ` (info);
  - `TOOLCHAIN-GO-PRE-124`: `go` directive below 1.24 means no `crypto/mlkem` or default hybrid TLS (info);
  - `DEP-PYCA-PRE-PQ`: `cryptography<47` (info).

### 6.6 Zip safety (`sources.open_zip`)
1. A `BadZipFile` raises `ArchiveRejected("not a valid zip")`.
2. More than `max_entries` entries → reject.
3. For each entry:
   - normalize `\` to `/`;
   - skip absolute paths, drive letters, `..` segments, symlinks (`(external_attr>>16) & 0o170000 == 0o120000`) and encrypted entries, recording each in `skipped`;
   - skip files larger than `max_file_bytes`;
   - reject the whole archive if `file_size/compress_size > max_ratio` and `file_size > 1 MiB`;
   - reject if the declared total exceeds `max_total_bytes`.
4. `read()` streams through `zf.open` in chunks and raises `ArchiveRejected` if the actual bytes exceed the declared size or the limit.
5. Never extract to disk. Nested archives are not opened.

## 7. Workstream C: knowledge, risk, outputs, CLI

### 7.1 Knowledge files (validated by `knowledge.load_knowledge()`, cached)
**`algorithms.toml`**
```toml
[[algorithm]]
id = "X25519MLKEM768"
aliases = ["x25519mlkem768", "X25519_MLKEM768"]
kind = "kem"                    # kem|key_agree|signature|cipher|hash|mac|protocol
quantum = "resistant"           # broken|weakened|resistant|classically_broken
category = "PQ"
tls_group = 0x11EC
oids = []
nist = "Hybrid ML-KEM-768 (FIPS 203) + X25519; RFC 10024 (Aug 2026)"
cbom = { primitive = "kem", parameter_set = "768", classical_level = 128, nist_q_level = 3, functions = ["encapsulate", "decapsulate"] }
sources = ["https://www.rfc-editor.org/rfc/rfc10024"]
```
Every `ALGORITHM_IDS` entry must be defined. Content comes from the detection spec's Q6 table, minus its [unverified] cells.

**`compliance.toml`**
```toml
[[deadline]]
id = "sama-inventory"
framework = "sama"
jurisdiction = "Saudi Arabia"
date = 2026-12-31
date_text = ""
title = "SAMA: cryptographic inventory procedures"
requirement = "Identify and classify all crypto assets, map them to data and systems, rank by migration priority, record third-party dependencies."
applies_to = "SAMA-licensed banks, finance, payment services, credit information and financing-support companies"
categories = ["inventory"]      # inventory|kex|sig|tls_version
verification = "secondary"      # secondary → rendered "(reported)"
sources = [{ title = "PostQuantum.com on SAMA Circular 482021280", url = "https://postquantum.com/security-pqc/sama-quantum-circular-inventory/" }]
```
Entries to ship:

| Id(s) | Date (date_text) | Verification | Categories |
|---|---|---|---|
| sama-inventory | 2026-12-31 | secondary | inventory |
| sama-risk-assessment | 2027-03-31 | secondary | inventory, kex, sig |
| pci-12-3-3 | 2025-03-31 ("in force since") | secondary | inventory, tls_version |
| dora-art6 | 2025-01-17 ("in force since") | secondary | inventory, kex |
| eu-start | 2026-12-31 | primary | inventory |
| eu-high-risk | 2030-12-31 | primary | kex, sig |
| eu-full | 2035-12-31 | secondary | kex, sig |
| nist-8547-deprecate | 2030-12-31 ("after 2030") | primary | kex, sig |
| nist-8547-disallow | 2035-12-31 ("after 2035") | primary | kex, sig |
| us-eo14412-kex | 2030-12-31 | primary | kex |
| us-eo14412-sig | 2031-12-31 | primary | sig |
| us-tls13 | 2030-01-02 | primary | tls_version |
| cnsa2-acquisition | 2027-01-01 | secondary | kex, sig |
| cnsa2-web-exclusive | 2033-12-31 | secondary | kex, sig |
| uk-ncsc-2028 / 2031 / 2035 | — | primary | inventory / kex / kex, sig |
| ca-2031 / ca-2035 | — | primary | kex / kex, sig |
| au-2030 | 2030-12-31 | primary | kex, sig |

**`remediation.toml`**
```toml
[[remediation]]
id = "nginx.hybrid"
title = "Turn on hybrid post-quantum key exchange in nginx"
platforms = ["nginx"]           # "*" = generic fallback
applies_to = ["TLS-KEX-CLASSICAL", "TLS-PQ-NOT-PREFERRED", "TLS-PQ-OBSOLETE-ONLY", "CFG-NGINX-CURVE-NO-PQ", "CFG-NGINX-GROUPS-NO-PQ"]
when = {}                       # optional, e.g. { platform = "openssl", version_lt = "3.5.0" }
effort = "config"               # config|provider|upgrade|replace
verification = "V"              # V|S only; "U" is a KnowledgeError
reviewed = 2026-12-06
steps = [
  "Run `nginx -V` to see which OpenSSL nginx uses. You need OpenSSL 3.5 or newer.",
  "With OpenSSL 3.5+, nginx needs no change unless a `ssl_ecdh_curve` line overrides the default. Delete lines such as `ssl_ecdh_curve X25519:prime256v1:secp384r1;`.",
  "If you must keep an explicit list, use the line below, then reload nginx.",
]
config = "ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;"
config_lang = "nginx"
config_verification = "V"
verify = ["openssl s_client -groups X25519MLKEM768 -tls1_3 -connect example.com:443 </dev/null 2>/dev/null | grep Negotiated  (macOS: /usr/bin/openssl is LibreSSL; use OpenSSL 3.5+)"]
pitfalls = ["`ssl_ecdh_curve X25519:prime256v1:secp384r1;` silently removes the hybrid group."]
sources = [
  { title = "NGINX blog: PQC support in NGINX", url = "https://blog.nginx.org/blog/pqc-nginx" },
  { title = "nginx ngx_http_ssl_module", url = "https://nginx.org/en/docs/http/ngx_http_ssl_module.html" },
]
```
Levels (sources are in `remediation_kb.md`; "assembled" snippets ship at S; nothing from [U] lines ships):
- **V:**
  - TLS servers: tls.generic_hybrid, openssl.upgrade_35, nginx.hybrid, haproxy.hybrid, caddy.hybrid, traefik.hybrid, iis.hybrid.
  - CDNs and cloud: cloudflare.pq, fastly.origin_pq, aws.elb_pq_policy, aws.apigw_pq_policy, gcp.lb_pq, azure.frontdoor_pq.
  - Distros: distro.ubuntu, distro.amazon_linux, distro.alpine.
  - Certificates: cert.no_public_pq_yet.
  - SSH: openssh.pq_kex (snippet at S); macos.ssh_client_pq_first, verified by direct observation on 2026-12-06 (macOS 26.6.2, OpenSSH_10.3p1). Its content:
    - Problem: `/etc/ssh/crypto.conf` → `KexAlgorithms ^ecdh-sha2-nistp256`.
    - Fix: `KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512` under `Host *` in `~/.ssh/config`.
    - Verify: `ssh -G <host> | grep kexalgorithms` must start with `mlkem768x25519-sha256`.
    - Server-side alternative: drop `ecdh-sha2-nistp256` from the server's KexAlgorithms.
  - Code: code.python.pyca_pq, code.python.ssl_groups, code.go.curve_preferences (snippet at S), code.swift.cryptokit_pq.
- **S:** every other `REMEDIATION_IDS` entry.

**Validator checks:**
- every id is in `REMEDIATION_IDS`, and vice versa;
- `verification ∈ {V, S}`;
- V entries have at least one https source;
- `applies_to` ids exist (endpoint ids from §7.2, or rule ids loaded via `pqcheckup.code.rules`, at integration);
- `reviewed` is present.

### 7.2 Endpoint findings (`endpoint_findings.findings_for_endpoint(ep, kb)`)

| Finding id | Trigger | Category | Severity | Remediation |
|---|---|---|---|---|
| TLS-PQ-OK | pq_default | PQ | info | — |
| TLS-PQ-NOT-PREFERRED | pq_supported_not_preferred | QV-KEX | medium | platform |
| TLS-PQ-OBSOLETE-ONLY | pq_obsolete_only | QV-KEX | medium | platform |
| TLS-PQ-OBSOLETE-OFFERED | obsolete group supported alongside a standard one | HYGIENE | info | platform |
| TLS-KEX-CLASSICAL | classical_only | QV-KEX | high | platform, then generic |
| TLS-NO-TLS13 | no_tls13 | QV-KEX | high | tls.enable_tls13 + platform |
| TLS-LEGACY-VERSION | tls1_0 or tls1_1 is True | WEAK | high | tls.disable_legacy_versions |
| TLS-PQ-LARGE-HELLO-FAIL | realistic_status=="failed" and control OK | HYGIENE | medium (confidence medium) | provider.ask_pq |
| TLS-CDN-ORIGIN-LEG | a cdn or load_balancer platform detected | HYGIENE | info | that platform's origin entry |
| TLS-H3-PQ-ONLY | HTTP/3 tested (`ep.http3.tested`) with kex pq_default AND TCP kex status no_tls13, classical_only, pq_obsolete_only or pq_supported_not_preferred (added 6 Dec 2026: a live site's www host behind Cloudflare gives X25519MLKEM768 over QUIC while TCP has no TLS 1.3) | PQ | info (high confidence) | none; verdict gains "Browsers using HTTP/3 already get post-quantum key exchange." Grade unchanged |
| TLS-H3-CLASSICAL | HTTP/3 tested and browsers get a classical group over it, while TCP is graded (not inconclusive/unreachable) | HYGIENE | info (high confidence) | none; verdict gains "HTTP/3 is classical too." or, when TCP is pq_default, "Browsers using HTTP/3 get classical key exchange." Grade unchanged |
| TLS-H3-ADVERTISED | kex status no_tls13, classical_only or pq_obsolete_only AND `alt-svc` offers `h3=` AND HTTP/3 was not tested or its test failed (the message then says "We could not test HTTP/3: <plain reason>.") (added in integration, 6 Dec 2026) | HYGIENE | info (medium confidence) | none; verdict gains "HTTP/3 is offered, so some browsers may see different results." |
| TLS-INCONCLUSIVE / TLS-UNREACHABLE | status | HYGIENE | info | — |
| CERT-QV-SIG | leaf key is classical | QV-SIG | low | cert.no_public_pq_yet |
| CERT-PQ | leaf key is ML-DSA, SLH-DSA or composite | PQ | info | — |
| CERT-WEAK | any non-root cert: RSA under 2048 or DSA, or MD5/SHA-1 signature | WEAK | critical | cert.replace_weak |
| CERT-EXPIRED / CERT-NOT-YET-VALID / CERT-UNTRUSTED / CERT-NAME-MISMATCH | from CertResult | HYGIENE | high | cert.fix_invalid |
| CERT-EXPIRING-SOON | days_remaining ≤ 14 | HYGIENE | medium | cert.fix_invalid |
| SSH-PQ-OK / SSH-UNREACHABLE | — | PQ / HYGIENE | info | — |
| SSH-KEX-CLASSICAL | no pq_kex | QV-KEX | high | openssh.pq_kex or dropbear.upgrade |
| SSH-KEX-WEAK / SSH-KEX-SHA1 | SSH_WEAK_KEX_HIGH / _MEDIUM | WEAK | high / medium | openssh.remove_weak |
| SSH-HOSTKEY-DSS / SSH-HOSTKEY-SHA1 | ssh-dss / ssh-rsa offered | WEAK | high / medium | openssh.remove_weak |
| SSH-HOSTKEY-QV | no `ssh-mldsa*` host key | QV-SIG | low | — |
| SSH-MACOS-CLIENT-CLASSICAL | PQ kex offered **and** `ecdh-sha2-nistp256` offered | QV-KEX | low (confidence medium) | macos.ssh_client_pq_first |

All endpoint findings have context ENDPOINT and confidence high unless the table says otherwise.

**Remediation selection** (`remediation_select.select(finding, platforms, kb)`):
1. Take the entries whose `applies_to` contains the rule id.
2. Keep those whose platform was detected and whose `when` condition holds.
3. Order them by layer: cdn, load_balancer, web_server, tls_library, os, ssh_server, hosting.
4. Keep at most 3. If none remain, use the generic entries (`platforms=["*"]`, at most 2).

Golden check: `endpoint_apache_openssl30` gives `[apache.hybrid, openssl.upgrade_35, distro.ubuntu]`.

### 7.3 Scoring and Mosca (`scoring.py`)
```
SEV={critical:100, high:75, medium:50, low:25, info:5}
CAT={QV-KEX:1.0, WEAK:1.0, SECRET:1.0, HYGIENE:0.9, QV-UNK:0.7, QV-SIG:0.6 (0.85 if tag "long-lived"), SYM:0.3, PQ:0.0}
CONF={high:1.0, medium:0.8, low:0.5}
CTX={endpoint:1, prod:1, config:1, manifest:0.8, vendored:0.5, generated:0.5, minified:0.5, test:0.4, example:0.4, docs:0.2}
risk_score = min(100, round(SEV*CAT*CONF*CTX) + (15 if urgent else 0))
mosca_urgent(f, shelf, horizon, today): shelf is not None and f.category==QV-KEX and
    shelf + EFFORT_YEARS[effort of f.remediation_ids[0], default "upgrade"] > (date(horizon,12,31)-today).days/365.25
EFFORT_YEARS={config:0.25, provider:0.25, upgrade:1.0, replace:2.0}
```
Findings sort by `(-risk_score, -severity_rank, rule_id, path, line)`. `top_actions` groups findings by their first remediation id, ranks groups by their highest risk score, and keeps 3.

### 7.4 Grading (`grading.py`)
```
BASE = {PQ_DEFAULT:A, PQ_SUPPORTED_NOT_PREFERRED:B, PQ_OBSOLETE_ONLY:C, CLASSICAL_ONLY:D, NO_TLS13:F}
CAPS = [("CAP-LEGACY-TLS",{"TLS-LEGACY-VERSION"},B), ("CAP-LARGE-HELLO",{"TLS-PQ-LARGE-HELLO-FAIL"},C),
        ("CAP-CERT-INVALID",{"CERT-EXPIRED","CERT-NOT-YET-VALID","CERT-UNTRUSTED","CERT-NAME-MISMATCH"},C),
        ("CAP-SSH-NO-PQ",{"SSH-KEX-CLASSICAL"},C), ("CAP-SSH-WEAK",{"SSH-KEX-WEAK","SSH-HOSTKEY-DSS"},D),
        ("CAP-CERT-BROKEN",{"CERT-WEAK"},F)]
worst(gs) = max(gs, key=GRADE_ORDER.index)
grade_endpoint(ep, findings):
    st = ep.tls.kex_status if ep.tls else UNREACHABLE
    if st not in BASE: return GradeResult(NOT_GRADED, None, [], [copy.not_graded_reason(st, ep)])
    ids = {f.rule_id for f in findings if f.target == f"{ep.host}:{ep.port}"}
    caps = [GradeCap(cid, g, copy.cap_reason(cid)) for cid, trig, g in CAPS if ids & trig]
    return GradeResult(worst([BASE[st]] + [c.grade for c in caps]), BASE[st], caps, copy.grade_reasons(st, caps))
grade_code(findings):   # only contexts prod/config/manifest; ignore categories PQ, SYM
    F if any critical with confidence ≥ medium; elif D if any high with confidence high;
    elif C if any (high & medium-conf) or (medium & high-conf); elif B if any QV-*/WEAK/SECRET; else A
overall_grade(gs) = worst(g for g in gs if g != NOT_GRADED) or NOT_GRADED
```

### 7.5 Report JSON (`json_report.render_json` = `serialization.dumps(report)`)
Outline: `{report_schema_version:"1.0", tool:{name, version, knowledge_reviewed}, scan_id, generated_at, options:{…}, summary:{overall_grade, headline, top_actions[], domain_grades{"host:port": {grade, base, caps[], reasons[]}}, code_grade, counts{critical…info}}, endpoints[EndpointResult], code:CodeScanResult|null, findings[Finding], deadlines[DeadlineView], remediations[RemediationView], methodology:{probes[], rubric_version:"1", limitations[]}}`.
- `options` excludes `ca_file` and `user_agent`.
- In web mode, `code.root_label` is the sanitized upload name, and no absolute paths appear anywhere.

### 7.6 HTML (`html.py`, stdlib only; every dynamic value goes through `html.escape`)
**Allowed output:**
- No `<script>`, no inline `style=` attributes, no event-handler attributes, no external resources.
- Links are `<a href>` with `rel="noopener noreferrer"` only.
- `standalone=True` embeds `assets/report.css` in one `<style>`. The fragment mode emits no `<style>`; the web app serves the CSS as `/static/report.css`.

**Structure:**
- Section ids follow PLAN §7.1, in order: `summary`, `actions`, `deadlines`, `endpoints`, `ssh`, `code`, `inventory`, `grading`, `methodology`, `glossary`.
- The raw probe log goes in `<details>`.

**Print:** `@media print` keeps table rows unbroken, starts a new page per major section, and shows the URL after each link.

### 7.7 CBOM mapping (CycloneDX 1.6, validated by `JsonStrictValidator(SchemaVersion.V1_6)`)

| Source | CycloneDX 1.6 component |
|---|---|
| Report | `bomFormat`, `specVersion:"1.6"`, `serialNumber: urn:uuid:<uuid5(scan_id)>`, `version:1`, `metadata.timestamp`, `metadata.tools.components[{type:"application", name:"pqcheckup", version}]`, `metadata.component{type:"application", name:"pqcheckup scan <id>"}` |
| Endpoint | `{type:"application", bom-ref:"target:<host>:<port>", name:"<host>:<port>"}` plus a `dependencies` entry that depends on its protocol and certificate refs |
| TLS version supported | `cryptographic-asset`, `bom-ref crypto/protocol/tls@<v>/<host>:<port>`, `protocolProperties{type:"tls", version, cipherSuites[{name, identifiers:["0x13","0x01"], algorithms:[group refs]}]}`. The 1.6 schema has no `tlsGroups` field, so groups go in `properties` (`pqcheckup:tls:supported_groups`, `pqcheckup:tls:preferred_group`) |
| TLS group | `assetType:"algorithm"`, `bom-ref crypto/algorithm/<slug>`, `algorithmProperties{primitive:"kem" (hybrid or ML-KEM) or "key-agree" (classical), parameterSetIdentifier, curve (classical EC), cryptoFunctions, classicalSecurityLevel, nistQuantumSecurityLevel}` (0 for classical, 3 for X25519MLKEM768, per algorithms.toml). Hybrids carry `properties pqcheckup:hybrid_components="ML-KEM-768,X25519"`; obsolete ones carry `pqcheckup:status=obsolete` |
| Certificate | `assetType:"certificate"`, `bom-ref crypto/certificate/<host>/sha256:<fp16>`, `certificateProperties{subjectName, issuerName, notValidBefore, notValidAfter, signatureAlgorithmRef, subjectPublicKeyRef, certificateFormat:"X.509"}`. Fingerprints go in properties |
| Public key | `assetType:"related-crypto-material"`, `relatedCryptoMaterialProperties{type:"public-key", algorithmRef, size, format:"SubjectPublicKeyInfo"}`. **Never `value`** |
| SSH | `protocolProperties{type:"ssh", version:"2.0", cryptoRefArray:[kex and host-key algorithm refs]}`, plus properties `pqcheckup:ssh:kex_algorithms` and `pqcheckup:ssh:host_key_algorithms` |
| Code finding | Algorithm asset deduplicated by algorithm id, with `evidence.occurrences[{location:"<rel path>#L<line>"}]` |
| Key material | related-crypto-material with type `private-key`, `public-key` or `secret-key`, `size`, and properties `pqcheckup:fingerprint` and `pqcheckup:path` |
| Code target | `{type:"application", bom-ref:"target:code:<label>"}` depending on its algorithm assets |

Never emit 1.7-only fields: `algorithmFamily`, `ellipticCurve`, certificate `serialNumber`/`fingerprint`, `certificateFileExtension`, `tlsGroups`, `tlsSignatureSchemes`.

### 7.8 SARIF mapping (code findings only; endpoint findings have no file location)
- **Top level:** `{"version":"2.1.0", "$schema":"https://json.schemastore.org/sarif-2.1.0.json", runs:[{tool:{driver:{name:"Post-Quantum Checkup", semanticVersion, informationUri (when PROJECT_URL is set), rules[]}}, results[], columnKind:"utf16CodeUnits"}]}`.
- **Rules:** `{id, name, shortDescription.text=title, fullDescription.text=message, help.text=<remediation titles>, properties:{tags:["security","cryptography","post-quantum",category], precision:confidence, "security-severity": "9.5"|"8.0"|"5.5"|"2.0"}}`. These map from critical, high, medium and low; info has no score.
- **Results:** `{ruleId, level: error (critical/high) | warning (medium) | note (low/info), message.text, locations[{physicalLocation:{artifactLocation:{uri:<posix rel path>, uriBaseId:"%SRCROOT%"}, region:{startLine}}}], partialFingerprints:{"pqcheckup/v1": finding.id}, properties:{severity, confidence, context, category, algorithm, risk_score}}`.

### 7.9 Markdown (`markdown.py`)
At most 80 lines:
- grade table per target;
- top 5 findings;
- top 3 actions with their verification label;
- next 3 deadlines;
- output file list.

It is used for `$GITHUB_STEP_SUMMARY`.

### 7.10 CLI (`cli.py`, argparse)
```
pqcheckup scan [DOMAIN ...] [--ssh] [--port N] [--ssh-port N] [--code PATH] [--exclude GLOB]...
             [--format html,json,cbom,sarif,md] [--out DIR|-] [--fail-on critical|high|medium|low|none]
             [--shelf-life YEARS] [--horizon 2030|2035] [--frameworks sama,pci,...|all] [--public-only]
             [--no-realistic] [--timeout S] [--no-snippets] [--quiet]
pqcheckup code PATH [--exclude GLOB]... [--format ...] [--out DIR|-] [--fail-on ...] [--no-snippets] [--quiet]
pqcheckup --version
```
**Defaults:**
- `--format html,json`, `--out ./pqcheckup-out`, `--fail-on none`.
- `--out -` writes the single requested format to stdout. It is an error if more than one format is requested.
- Domains accept `host`, `host:port` or a URL. The CLI allows IPs and private hosts unless `--public-only` is given.
- At least one domain or `--code` is required.

**Terminal summary** (always printed unless `--quiet`): one line per target with its grade and verdict, the top fix with its verification label, and the files written. ANSI color only on a TTY when `NO_COLOR` is unset.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | A finding at or above `--fail-on` exists (confidence ≥ medium, context in endpoint/prod/config/manifest, category ≠ PQ) |
| 2 | Usage or input error |
| 3 | Nothing could be scanned (all targets unreachable or blocked, or the code path is missing) |
| 4 | Internal error (traceback only with `PQCHECKUP_DEBUG=1`) |

## 8. Workstream D: web app, deploy, CI, Action

### 8.1 Routes

| Method | Path | Purpose and controls |
|---|---|---|
| GET | `/` | Landing page and form: domain, port (443/8443), SSH checkbox plus authorization checkbox, "your situation" (frameworks), data shelf-life (<1y→0.5, 1–5→3, 5–10→7.5, 10+→15, not sure→None). Sets the CSRF cookie |
| POST | `/scan` | CSRF → validate → blocklist → rate limits → cache or in-flight dedupe → enqueue → 303 to `/r/{id}` |
| GET | `/r/{id}` | Result page: pending (JS polling plus `<meta refresh 3>` fallback), done (fragment, share box, audit call to action), or error. `noindex`, `Cache-Control: no-store` |
| GET | `/api/r/{id}/status` | `{state, progress, grade}` |
| GET | `/r/{id}/report.html` · `/report.json` · `/cbom.json` | Downloads with `Content-Disposition: attachment`. HTML also gets `Content-Security-Policy: sandbox` |
| GET/POST | `/code` | Upload form; POST takes a ≤20 MB `.zip`, CSRF, 5 per hour → 303 to `/c/{id}` |
| GET | `/c/{id}`, `/api/c/{id}/status`, `/c/{id}/report.html`, `/report.json`, `/cbom.json`, `/results.sarif` | Private code result: banner saying it is deleted in 24 hours, no share box |
| GET/POST | `/audit` · GET `/audit/thanks` | Lead form, prefilled from `?scan=<id>`. CSRF, 5 per hour, honeypot field `website` |
| GET/POST | `/opt-out` · POST `/opt-out/verify` | Issue a token, then verify via `net.connect.fetch_https_text(domain, "/.well-known/pqcheckup-optout.txt")` |
| GET | `/about`, `/terms`, `/privacy` | About renders RUBRIC_* from `risk.grading` and the probe list from `docs/scanning.md` content. Terms and privacy are marked "draft, legal review pending" |
| GET | `/healthz` | `{"status":"ok","db":true,"workers":n,"version":...}` (DB `SELECT 1`) |
| GET | `/robots.txt`, `/.well-known/security.txt`, `/static/*` | robots disallows `/r/ /c/ /api/` |

**Lead fields:**
- **Required:** name, email, consent.
- **Optional:** company, country (PK/SA/AE/QA/BH/KW/OM/other), role, domains (≤500 chars), frameworks, budget (<$1k / $1–3k / $3–10k / >$10k / not sure), message (≤2,000 chars), hidden scan_id.

### 8.2 Security controls
**Input validation (`validation.normalize_target`):**
1. Strip whitespace and reject input over 300 characters.
2. If the input is a URL, extract the host and port with `urlsplit`.
3. Strip any trailing dot and lower-case the host.
4. **Reject IP literals.**
5. IDNA-encode the host.
6. Each label must match `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`; at most 253 characters and at least 2 labels.
7. Reject reserved TLDs: `localhost`, `local`, `internal`, `test`, `invalid`, `example`, `onion`, `arpa`, `home`, `lan`, `corp`.
8. The port must be 443 or 8443.
9. Check the blocklist for the domain and every parent domain.

**SSRF:**
- The engine always runs with `IpPolicy.PUBLIC_ONLY` (§5.1).
- A `BlockedAddress` returns a 400 page saying "this name points to a private or reserved address".

**CSRF:**
- Double-submit cookie: `pqck_csrf` holds a 32-byte token, set `HttpOnly`, `SameSite=Strict`, and `Secure` in production.
- A hidden field must match it (`hmac.compare_digest`).
- In production, the `Origin` header must equal `PQCHECKUP_PUBLIC_URL` when present.
- A failure returns 403.

**Headers on every response:**
- `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: same-origin` (`no-referrer` makes browsers send `Origin: null` on same-site form posts, which the production Origin check refuses)
- `X-Frame-Options: DENY`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Cross-Origin-Opener-Policy: same-origin`
- HSTS `max-age=31536000` in production only.
- Result pages add `X-Robots-Tag: noindex`.

**Body limits:** ASGI middleware checks `Content-Length` and counts streamed bytes. The cap is 21 MB on `/code` and 16 KB elsewhere; over the cap returns 413.

**Uploads:**
1. Check the filename ends in `.zip` and the first 4 bytes are `PK\x03\x04`.
2. Copy the upload into `mkdtemp(prefix="pqcheckup-up-", dir=TMP)` (mode 0700) with a byte counter, then close the UploadFile.
3. The job runs `with open_zip(...) as src` and finally calls `shutil.rmtree`.
4. `ArchiveRejected` becomes an error state with the message "Archive rejected: <reason>".

**Rate limits:**
- SQLite `rate_events` sliding windows keyed by `HMAC(secret, client_ip)` or by target.
- The client IP is read from `Fly-Client-IP` only when `PQCHECKUP_TRUST_PROXY=fly`.
- Over the limit returns 429 with `Retry-After`.

**Templates and logging:**
- Jinja2 autoescaping. Only `render_html(..., standalone=False)` output is marked safe.
- uvicorn runs with `access_log=False`. Our middleware logs method, path template, status and duration, with no IPs or query strings.

### 8.3 Background jobs (`jobs.py`)
- **`JobManager`:**
  - A `ThreadPoolExecutor(PQCHECKUP_WORKERS)`, started in the FastAPI lifespan.
  - Queue cap: queued + running ≥ `PQCHECKUP_MAX_QUEUE` → 503 "busy, try again in a minute".
  - `PQCHECKUP_SYNC_JOBS=1` runs jobs inline (tests only).
- **Endpoint job:**
  1. Set the state to `running`.
  2. Call `scanner.scan_endpoint(spec, ScanOptions(ip_policy=PUBLIC_ONLY, ssh=..., user_agent=f"pqcheckup/{v} (post-quantum readiness check; +{PUBLIC_URL}/about)", include_snippets=False, frameworks, shelf_life_years), progress)`. Progress writes to the DB are throttled to one per second, with a hard budget of 90 s.
  3. Run `build_report`.
  4. Store `raw_json` (the EndpointResult), `report_json` and `grade`, then set the state to `done`.
  5. On any exception, set `error` with a safe message and log the stack trace.
- **Cache and in-flight dedupe:**
  - If a `done` scan with the same `(target, ssh)` finished within `PQCHECKUP_CACHE_TTL_S`, create a new row and rebuild its report from the cached `raw_json` with the new options, without touching the network.
  - If a queued or running scan with the same key exists, redirect to it.
- **Code job:** `include_snippets=False`, `code_deadline_s=120`. The temp dir is removed in `finally`.
- **On startup:** `queued` or `running` rows become `error: "interrupted, please rescan"`.
- **Cleanup thread** (every 10 minutes) deletes:
  - code scans older than 24 hours;
  - endpoint scans older than 90 days;
  - `rate_events` older than 24 hours;
  - `pqcheckup-up-*` directories older than 10 minutes;
  - expired opt-out tokens.

### 8.4 SQLite schema (`db.py`)
- **Connection settings:** WAL, `busy_timeout=5000`, one short-lived connection per operation.
- **Migrations:** `CREATE TABLE IF NOT EXISTS`, tracked in `schema_version`.
```sql
CREATE TABLE scans(id TEXT PRIMARY KEY, kind TEXT CHECK(kind IN('endpoint','code')), target TEXT, ssh INTEGER DEFAULT 0,
  options_json TEXT NOT NULL, state TEXT CHECK(state IN('queued','running','done','error')), progress TEXT, error TEXT,
  created_at TEXT NOT NULL, finished_at TEXT, requester_hash TEXT NOT NULL, raw_json TEXT, report_json TEXT, grade TEXT);
CREATE INDEX scans_cache ON scans(kind, target, ssh, state, finished_at);
CREATE TABLE leads(id INTEGER PRIMARY KEY, created_at TEXT, name TEXT, email TEXT, company TEXT, country TEXT, role TEXT,
  domains TEXT, frameworks TEXT, budget TEXT, message TEXT, scan_id TEXT, consent INTEGER NOT NULL);
CREATE TABLE blocklist(domain TEXT PRIMARY KEY, added_at TEXT, expires_at TEXT, method TEXT);
CREATE TABLE optout_tokens(domain TEXT, token TEXT, created_at TEXT, PRIMARY KEY(domain, token));
CREATE TABLE rate_events(bucket TEXT, key TEXT, ts REAL);  CREATE INDEX rate_idx ON rate_events(bucket, key, ts);
CREATE TABLE events(type TEXT, ref TEXT, ts TEXT);   -- scan_created, scan_done, result_view_creator, result_view_other, download_*, lead_submitted, code_scan_created
```
- **IDs:** `secrets.token_urlsafe(16)` (22 characters). Path parameters must match `^[A-Za-z0-9_-]{22}$`.
- **Admin CLI:** `pqcheckup-admin leads list|export --csv`, `blocklist add|remove|list`, `stats`, `purge`.
- **Opt-out success:** add the domain to the blocklist for 2 years and delete stored results for the domain and its subdomains.

### 8.5 Environment variables (`config.Settings.from_env()`)

| Variable | Default | Notes |
|---|---|---|
| `PQCHECKUP_ENV` | development | `production` turns on HSTS, Secure cookies and strict startup checks |
| `PQCHECKUP_SECRET_KEY` | random per process (dev only) | Required in production, ≥32 characters. Used for IP HMAC and CSRF |
| `PQCHECKUP_PUBLIC_URL` | `http://localhost:8080` | https required in production |
| `PQCHECKUP_DB_PATH` | `./build/pqcheckup.db` | `/data/pqcheckup.db` on Fly |
| `PQCHECKUP_TMP_DIR` | `tempfile.gettempdir()` | Not on the volume |
| `PQCHECKUP_WORKERS` / `PQCHECKUP_MAX_QUEUE` | 4 / 50 | |
| `PQCHECKUP_CACHE_TTL_S` | 3600 | |
| `PQCHECKUP_RATE_SCAN_HOUR` / `_DAY` | 10 / 30 | Per IP |
| `PQCHECKUP_RATE_TARGET_DAY` | 30 | Fresh scans per target |
| `PQCHECKUP_RATE_UPLOAD_HOUR` / `PQCHECKUP_RATE_FORM_HOUR` | 5 / 5 | |
| `PQCHECKUP_MAX_UPLOAD_MB` | 20 | |
| `PQCHECKUP_RESULT_RETENTION_DAYS` / `PQCHECKUP_CODE_RETENTION_HOURS` | 90 / 24 | |
| `PQCHECKUP_TRUST_PROXY` | none | `fly` reads `Fly-Client-IP` |
| `PQCHECKUP_CONTACT_EMAIL` | "" | Required in production; shown on about, opt-out and security.txt |
| `PQCHECKUP_SCANNER_IPS` | "" | Listed on `/about` |
| `PQCHECKUP_ALLOW_PRIVATE_TARGETS` | 0 | Tests only; startup fails if set in production |
| `PQCHECKUP_SYNC_JOBS` | 0 | Tests only |
| `PQCHECKUP_LOG_LEVEL` | INFO | |
| `PQCHECKUP_DEBUG` | 0 | CLI tracebacks |
| `PQCHECKUP_OPENSSL` / `PQCHECKUP_REQUIRE_OPENSSL` | — | Tests |

### 8.6 Dockerfile, entrypoint and fly.toml
- **Dockerfile:**
  - `FROM python:3.13-slim`; env `PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1`;
  - `useradd -u 10001 app`; copy `pyproject.toml README.md LICENSE NOTICE pqcheckup/`; `pip install ".[web]"`;
  - `ENV PQCHECKUP_DB_PATH=/data/pqcheckup.db`; `EXPOSE 8080`;
  - `ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]`, `CMD ["pqcheckup-web","--host","0.0.0.0","--port","8080"]`.
- **`docker-entrypoint.sh`:** `chown -R app:app /data`, then `exec setpriv --reuid=10001 --regid=10001 --init-groups "$@"`. Fly volumes mount owned by root.
- **fly.toml:**
  - `app="pqcheckup"`, `primary_region="fra"` (the owner may change it before deploy), `kill_timeout="30s"`;
  - `[env]`: `PQCHECKUP_ENV=production`, `PQCHECKUP_DB_PATH=/data/pqcheckup.db`, `PQCHECKUP_TRUST_PROXY=fly`, `PQCHECKUP_WORKERS=4`;
  - `[http_service]`: `internal_port=8080`, `force_https=true`, `auto_stop_machines="off"`, `min_machines_running=1`, concurrency 50/100 requests, check `GET /healthz` every 30 s;
  - `[[mounts]] source="pqcheckup_data" destination="/data"`;
  - `[[vm]] size="shared-cpu-1x" memory="512mb"`.
- **Operational notes:**
  - Exactly **one** machine, because SQLite lives on the volume.
  - Secrets are set with `fly secrets set` at deploy time (owner action).
  - **No deploy in v1.**

### 8.7 CI (`.github/workflows/ci.yml`)
Triggers: push, pull_request, and a weekly `schedule`. Jobs:

| Job | What it runs |
|---|---|
| `lint` | `ruff check .` and `ruff format --check .` |
| `test` | Matrix of Python 3.11–3.14 on ubuntu-latest: `pip install -e ".[web,dev]"`, then `pytest` |
| `tls-integration` | Container `debian:trixie`: `apt-get install -y python3 python3-venv openssl`, then `PQCHECKUP_REQUIRE_OPENSSL=1 pytest -m openssl tests/net` |
| `action-selftest` | `uses: ./` with `path: tests/fixtures/code/python` and `fail-on: none`, then asserts the outputs exist |
| `docker-smoke` | `docker build`, `docker run -e PQCHECKUP_ENV=development`, then `curl --retry 10 --retry-connrefused localhost:8080/healthz` |
| `network` | Schedule only, `continue-on-error: true`: `pytest -m network` |

### 8.8 GitHub Action (`action.yml`, composite)
- **Inputs:** `path` (default `.`), `domains` (space-separated), `ssh` (`false`), `fail-on` (`high`), `formats` (`sarif,md,json`), `out` (`pqcheckup-out`), `exclude` (newline-separated globs).
- **Outputs:** `sarif`, `grade`.
- **Steps:**
  1. `actions/setup-python@v5` with 3.12.
  2. `python -m pip install "$GITHUB_ACTION_PATH"`.
  3. A bash step that passes all inputs as **env vars**, never interpolated into the script.
  4. Build an args array; run `pqcheckup code` (or `pqcheckup scan ... --code`) under `set +e`.
  5. Append the markdown to `$GITHUB_STEP_SUMMARY`, set the outputs, and exit with pqcheckup's code.
- **Documentation:** `docs/github-action.md` shows `github/codeql-action/upload-sarif` for code-scanning upload.

## 9. Test plan and acceptance criteria

| Module (owner) | Tests | Acceptance |
|---|---|---|
| contracts (coord) | `test_contracts.py` | Every golden file round-trips (to_jsonable then from_dict); HRR constant equals sha256("HelloRetryRequest") |
| `tlswire` (A) | Builder output byte-identical to the prototype (patched RNG); canned HRR, ServerHello, alert and TLS 1.2-with-DOWNGRD parsing; 2,000 random byte strings | Never raises outside `tlswire`; every malformed input becomes `MALFORMED` |
| `tlsprobe`, fake server (A) | `fake_tls.py` scripted responder: HRR for chosen groups, alert 40, alert 70, RST, silence on a ClientHello over 1,000 B, 0x6399-only | Statuses respectively: pq_default · classical_only · no_tls13 · inconclusive (RST on PQ only) · realistic `failed` → TLS-PQ-LARGE-HELLO-FAIL · pq_obsolete_only |
| `tlsprobe`, OpenSSL (A, marked `openssl`) | `s_server -accept 127.0.0.1:P -tls1_3 -groups X25519MLKEM768:X25519` | pq_default; 0x11EC supported; 0x11EB not_supported; preferred 0x11EC; realistic ok with `server_share_len == 1120` |
| | `-groups X25519:secp256r1` (TLS 1.2 + 1.3) | classical_only; tls1_2 True |
| | `-tls1_2` | no_tls13; groups not_tested |
| | `-serverpref -groups X25519:X25519MLKEM768` | pq_supported_not_preferred, preferred 0x001D |
| | `-tls1 -cipher DEFAULT@SECLEVEL=0` | tls1_0 True (skip if s_server refuses) |
| `certs` (A) | Certificates from `helpers/pki.py` served by `s_server`: local CA (untrusted, then trusted via `ca_file`), expired, name mismatch, RSA-1024/SHA-1, ML-DSA-65 self-signed | Correct `trusted`, `hostname_match`, `key_algorithm`, `key_size`, `signature_hash`. `chain_source` is `verified` or `unverified` on 3.13+ and `leaf_only` on 3.11/3.12 |
| `ssh` (A) | `fake_ssh.py`: pre-banner lines; KEXINIT sent before or after the client banner; packet_length 0 / 10 MB; garbage; silence | Lists parsed exactly; pseudo names ignored; `pq_kex_first` correct; oversized or garbage input gives an `error`, never an exception or hang (≤ timeout) |
| `ipguard` (A) | Table: 127.0.0.1, 10.1.2.3, 172.16.0.1, 192.168.1.1, 169.254.169.254, 100.64.0.1, 0.0.0.0, 224.0.0.1, 240.0.0.1, 198.18.0.1, 168.63.129.16, ::1, fe80::1, fc00::1, fd00:ec2::254, ff02::1, ::ffff:127.0.0.1, 64:ff9b::7f00:1, 2002:7f00:1::, 2001:0::1 | All blocked. 8.8.8.8, 1.1.1.1 and 2606:4700:4700::1111 are allowed. A name resolving to public + private addresses → BlockedAddress; `open_tcp` re-checks |
| `fingerprint` (A) | Synthetic header sets, including the four observed today | cloudflare / sucuri / google_frontend / github detected; Apache+Ubuntu+OpenSSL 3.0.13 → three matches with version "3.0.13" |
| live (A, marked `network`) | google.com, cloudflare.com, github.com (+22), www.wikipedia.org; further hosts from a private TOML file when `PQCHECKUP_LIVE_HOSTS` is set (skipped otherwise) | Matches the facts observed on 2026-12-06 (PLAN §6.4); each test names its exact host (apex and www are never substituted) |
| rules (B) | Schema validation; ReDoS lint; ids unique; algorithm ∈ ALGORITHM_IDS; remediation ⊆ REMEDIATION_IDS; minimum rule counts | 100% pass |
| `strip` (B) | Per language: comments blanked, newlines kept, `"https://x"` kept, nested Rust comments | Line numbers identical before and after |
| precision (B) | `tests/fixtures/code/<lang>` with `expect.toml` (`[[expect]] file, line, rule, severity?` and `[[negative]] file`); at least 8 TP and 6 TN cases per language, including comments, docs strings, `RSA/ECB/OAEP` (no ECB finding), `DESCRIPTION` (no DES finding), `hashlib.md5(usedforsecurity=False)` (info) | Recall 100% of expected TPs; precision ≥ 0.90 per language; zero findings at confidence ≥ medium in `tn_*` files |
| configs (B) | nginx/apache/haproxy/sshd/openssl.cnf/terraform TP and TN fixtures, including Apple's `crypto.conf` line and an ALB listener without `ssl_policy` | Expected rule ids and lines |
| keys (B) | Keys generated at runtime (no private keys committed): RSA-1024 PKCS#1, EC PKCS#8, encrypted PKCS#8, OpenSSH ed25519, .p12 with password, JKS magic, ML-DSA certificate | Correct metadata. **No 40-character substring of any PEM body appears in JSON, SARIF, CBOM, HTML or Markdown output** |
| sources (B) | Zip bomb (ratio > 100), `../evil`, `/abs`, symlink entry, 20,001 entries, lying header size, non-zip | Reject or skip as specified; nothing is written outside the temp dir |
| knowledge (C) | Validators | `U` rejected; REMEDIATION_IDS complete in both directions; V entries have sources; SAMA entries render "(reported)" |
| findings, scoring, grading (C) | Each rubric row and cap; every golden file | Golden expected grades (§2 table). Mosca with today = 2026-12-06 and horizon 2030: shelf 3 + config → not urgent; shelf 5 → urgent. `days_remaining(sama-inventory)` = 25. Remediation selection for the Apache golden file as in §7.2 |
| report (C) | JSON, HTML, CBOM, SARIF, Markdown for every golden file and the code result | CBOM passes `JsonStrictValidator(V1_6)`. SARIF has the required keys, relative URIs and startLine ≥ 1. HTML has section ids in order, escapes a `<script>x</script>` injected into header, banner and subject fields, and contains no `<script`, `style=` or external `src=`/`href=` resources. Markdown is ≤ 80 lines |
| CLI (C) | Monkeypatched `api` | Exit codes 0/1/2/3/4; `--out -`; file names from OUTPUT_FILENAMES |
| web (D) | TestClient with a golden-data `ScannerPort` and `PQCHECKUP_SYNC_JOBS=1`: pages 200; CSP and headers on every response; POST without CSRF → 403; valid scan → 303 then a done page with the grade; the share page has no code findings; IP literal, `localhost`, `foo.internal`, port 25, a name resolving to 10.0.0.1 → 400; blocklisted domain → 403; 11th scan within the hour → 429; 31st scan of a target in a day → 429; second scan within 1 h → no scanner call (spy) and a new id; 21 MB upload → 413; non-zip → 400; `ArchiveRejected` → error page; upload temp dir is empty after the job; lead stored and the honeypot rejects; opt-out with a mocked fetch → blocklisted and results deleted; `/healthz` 200; no template contains `<script src="http` or external CSS | All pass |
| web e2e (D, marked `integration`) | Real engine plus a local `s_server` with `PQCHECKUP_ALLOW_PRIVATE_TARGETS=1`; real `open_zip` on a crafted zip bomb | Grade shown; zip bomb rejected |
| e2e live (coord, marked `integration`+`network`) | `pqcheckup.api.scan` | google.com B, cloudflare.com B, github.com D, plus the graded hosts from `PQCHECKUP_LIVE_HOSTS` when set; the overall grade is the worst expected grade of the hosts scanned |

## 10. Work split: four parallel workstreams with strict file ownership

### 10.1 Ownership
A builder may only create or edit files in their own list. Everything else is read-only to them.

**A: Network scanners**
- `pqcheckup/net/**`
- `pqcheckup/knowledge/fingerprints.toml`
- `tests/net/**`
- `docs/scanning.md`

Depends only on the Phase 0 contracts. Deliverable: everything in §5, all A tests green on this machine, including `openssl`-marked tests.

**B: Code scanner**
- `pqcheckup/code/**`, `pqcheckup/rules/**`
- `pqcheckup/knowledge/packages.toml`
- `tests/code/**`, `tests/fixtures/code/**`
- `docs/rules.md`

Deliverable: everything in §6, with precision and recall targets met.

**C: Knowledge, risk, outputs, CLI**
- `pqcheckup/knowledge/{__init__.py, algorithms.toml, compliance.toml, remediation.toml}`
- `pqcheckup/risk/**`, `pqcheckup/report/**`
- `pqcheckup/api.py`, `pqcheckup/cli.py`, `pqcheckup/__main__.py`
- `tests/risk/**`, `tests/report/**`, `tests/test_cli.py`
- `docs/grading.md`, `docs/cli.md`

Works against the golden files until A and B land.

**D: Web, deploy, CI, Action**
- `pqcheckup/web/**` (templates and static included)
- `Dockerfile`, `.dockerignore`, `docker-entrypoint.sh`, `fly.toml`
- `.github/workflows/ci.yml`, `action.yml`
- `tests/web/**`
- `docs/web.md`, `docs/github-action.md`

Works against the fake `ScannerPort` until integration.

**Coordinator**
- Everything in Phase 0, plus `tests/test_e2e_live.py`, `README.md` and `NOTICE`.
- Applies contract changes.

### 10.2 Sequencing
1. **Phase 0 (coordinator, about half a day).**
2. **Phase 1: A, B, C and D in parallel.** Estimates: A ≈ 3 days, B ≈ 4, C ≈ 4, D ≈ 4. Builders run `pytest -m "not integration and not network"` on their own directories.
3. **Phase 2: integration (coordinator, 1–2 days).**
   - Run the whole suite, including the `integration` marker.
   - Fix mismatches through the file owners.
   - Write `test_e2e_live.py`.
   - Run the §11 checklist.

Cross-team ids are frozen in constants: `REMEDIATION_IDS`, `ALGORITHM_IDS` and `PLATFORM_KEYS`. B's rules and A's fingerprints may only use them, and C must define all of them.

### 10.3 Contract-change protocol
1. A builder needing a model, constant or signature change sends the coordinator the exact diff and the reason.
2. The coordinator applies it to the frozen files, regenerates the golden files if needed, and notifies all four builders.
3. Builders rebase or reload.
4. No builder edits another builder's files. Integration bugs go back to the owning builder.

## 11. Integration and verification checklist ("100% working, launchable")
Run from the repository root:

| # | Command | Expected |
|---|---|---|
| 1 | `uv venv --python 3.14 .venv && source .venv/bin/activate && uv pip install -e ".[web,dev]"` | Installs cleanly |
| 2 | `ruff check . && ruff format --check .` | No findings |
| 3 | `PQCHECKUP_REQUIRE_OPENSSL=1 pytest -rs` | 0 failed; no skips mentioning openssl; integration tests pass |
| 4 | `pytest -m network -v` | All pass (live expectations from 2026-12-06; update the test if a site has really changed) |
| 5 | `pqcheckup --version` | `pqcheckup 0.1.0` |
| 6 | `pqcheckup scan google.com github.com cloudflare.com --ssh --format html,json,cbom,md --out build/verify; echo $?` | Exit 0. Terminal shows google.com **B**, github.com **D**, cloudflare.com **B**. Four files written |
| 7 | `python -c "from cyclonedx.schema import SchemaVersion; from cyclonedx.validation.json import JsonStrictValidator as V; print(V(SchemaVersion.V1_6).validate_str(open('build/verify/pqcheckup-cbom.json').read()) or 'VALID')"` | `VALID` |
| 8 | `pqcheckup code tests/fixtures/code --format sarif,json,md --out build/verify-code --fail-on high; echo $?` | Exit 1; SARIF written; no private-key material in any output |
| 9 | `pqcheckup scan 127.0.0.1 --public-only; echo $?` and `pqcheckup scan nonexistent.invalid; echo $?` | Exit 3 with "blocked: loopback" / "could not resolve" |
| 10 | `PQCHECKUP_DB_PATH=build/dev.db pqcheckup-web --port 8080` then `curl -s localhost:8080/healthz` and `curl -sI localhost:8080/ \| grep -i content-security-policy` | `{"status":"ok",...}`; CSP header present |
| 11 | Manual browser run-through on localhost (screenshots via Playwright are fine) | cloudflare.com scan shows B with the Cloudflare-specific fix; the three downloads work; zip of `tests/fixtures/code/python` gives a private code page with no snippets; temp dir empty afterwards; audit form → `pqcheckup-admin leads list` shows the row; `/about` shows the rubric |
| 12 | Open `build/verify/pqcheckup-report.html` and print-preview it | Readable; no cut table rows; no network requests (DevTools) |
| 13 | Spot-check Chrome DevTools → Security on google.com, github.com and cloudflare.com | Key exchange shown by Chrome equals `preferred_group_name` in the JSON |
| 14 | `docker build -t pqcheckup . && docker run --rm -p 8080:8080 -e PQCHECKUP_ENV=development pqcheckup` (on a Docker host or in CI `docker-smoke`) | `/healthz` 200. **Docker is not installed on this Mac**, so CI covers this |
| 15 | GitHub Actions on a pushed branch (needs owner approval to push) | `lint`, `test` (3.11–3.14), `tls-integration`, `action-selftest` and `docker-smoke` are green |

**Launchable** = rows 1–13 green locally and rows 14–15 green in CI. **Owner-approval items before public launch:**
- `fly launch` / volume / `fly secrets set` / deploy;
- domain and DNS;
- `PQCHECKUP_CONTACT_EMAIL` and published egress IPs;
- legal review of terms and privacy;
- PyPI registration of `pqcheckup`;
- trademark check for "Post-Quantum Checkup";
- a final knowledge-base `reviewed` pass.

### Critical Files for Implementation
- `pqcheckup/models.py`
- `pqcheckup/net/tlsprobe.py`
- `pqcheckup/risk/grading.py`
- `pqcheckup/knowledge/remediation.toml`
- `pqcheckup/web/app.py`
