# Post-Quantum Checkup: Product Plan (v1)

Date: 2026-12-06 · Status: v1 scope locked · License: Apache-2.0
Package and CLI: `pqcheckup` · Product: **Post-Quantum Checkup** · Inputs: five private research notes, plus `tools/prototype_hrr_probe.py` (live-verified, matches Chrome).

Business sections (target users, positioning, funnel, pricing, metrics) are kept outside the public repository.

Fact rule: every claim here comes from those notes or from direct observation on 2026-12-06. Anything the notes call secondary is marked **(reported)**. Anything they call unverified is left out.

## 1. Summary
Post-Quantum Checkup is a hosted web app that needs no install. A non-expert gets one plain-language report on whether their website, SSH server, certificate and (optionally) code are ready for post-quantum cryptography (PQC). The report:
- names the exact fix for the server, CDN or platform we detect;
- lists the regulatory deadlines that apply;
- gives a shareable A–F **PQ Readiness Grade**.

An open-source engine and CLI (Apache-2.0) power the web app and serve developers in CI. Each web result links to a form for requesting a full audit.

## 2. Problem
- **The threat.** Shor's algorithm breaks RSA, DH, ECDH/X25519, ECDSA and EdDSA. NIST IR 8547 (final, Oct 2026) deprecates every quantum-vulnerable public-key algorithm after 2030 and disallows them after 2035, at any key size.
- **Harvest now, decrypt later (HNDL).** Traffic recorded today under classical key exchange can be decrypted later. NIST, NSA and OpenSSH all rank key exchange ahead of signatures.
- **Small fixes, but stack-specific:**
  - OpenSSL 3.5+ (and nginx, Apache and HAProxy built on it) offers X25519MLKEM768 by default.
  - The usual failure is a legacy hardening line such as `ssl_ecdh_curve X25519:prime256v1:secp384r1;` that silently removes it.
  - Windows/IIS has PQ off by default, and AWS ALB/NLB need an explicit `-PQ-` policy.
  - Even macOS's built-in ssh client prefers classical ECDH when the server offers both (observed 2026-12-06).
- **Origins lag.** About 70% of browser traffic to Cloudflare uses hybrid ML-KEM, but only about 15% of origins do (Cloudflare, Sep 2026); Red Sift measured about 11% (Aug 2026).
- **Dated obligations reach SMB-sized firms.**
  - SAMA-licensed finance and payment companies: inventory procedures by 31 Dec 2026 and a quantum risk assessment by 31 Mar 2027 (reported).
  - Every PCI-scoped business: PCI DSS Req. 12.3.3 (cipher-suite and protocol inventory) has been mandatory since 31 Mar 2025.

## 5. v1 scope

### 5.1 In scope
1. **Endpoint scanner** (pure-Python sockets):
   - TLS version support for 1.0, 1.1, 1.2 and 1.3.
   - A control probe (x25519, then secp256r1) before any PQ probes.
   - PQ group probes for 0x11EC, 0x11EB, 0x11ED, 0x0200–0x0202, and the obsolete 0x6399 and 0x639A (flagged as obsolete).
   - A server-preference probe: what a client offering X25519MLKEM768 + x25519 actually gets.
   - An optional realistic full-size ML-KEM ClientHello, only when pyca's `mlkem` works at runtime.
   - The certificate chain via Python `ssl`.
   - SSH banner and KEXINIT, opt-in only.
   - Platform fingerprinting from HTTP headers, certificate issuer and SSH banner.
2. **Code scanner.** The CLI scans a local path. The web app scans a zip of up to 20 MB, processed in a temp dir and deleted immediately.
   - Our own TOML rules with keyword prefilter, comment stripping, and context and confidence.
   - Languages: Python, JS/TS, Java/Kotlin, Go, C#, PHP, Ruby, Rust, C/C++, Swift/ObjC.
   - Manifests, configs (nginx, Apache, HAProxy, ssh, openssl.cnf, Terraform AWS), and PEM/SSH key material (metadata only).
3. **Risk engine:** severity plus confidence, HNDL weighting, an optional Mosca shelf-life input, and the A–F rubric in §6.
4. **Knowledge files:**
   - an algorithm classification table;
   - a compliance timeline with a source URL and verification level per entry;
   - a remediation knowledge base (KB) where [V] entries ship as instructions, [S] entries ship with "confirm in official docs" wording, and [U] entries are excluded.
5. **Outputs:** self-contained HTML (print-to-PDF friendly), JSON, CycloneDX 1.6 CBOM, SARIF 2.1.0 for code findings, and a Markdown summary.
6. **CLI:**
   - `pqcheckup scan <domain>... [--ssh] [--code PATH] [--format ...] [--out DIR] [--fail-on SEV]`
   - `pqcheckup code PATH`
   - CI exit codes, and a composite GitHub Action.
7. **Web app** (`pqcheckup[web]`: FastAPI, Jinja2, vanilla JS, SQLite):
   - landing page and scan form; results at `/r/{id}`; downloads;
   - zip upload; audit lead form; verified opt-out;
   - about/how-it-works, terms and privacy pages;
   - the full security baseline (§10 and IMPLEMENTATION_PLAN §8).
8. **Deployment files:** Dockerfile, fly.toml and a health endpoint. We **do not deploy** without owner approval.
9. **Quality:** hermetic `openssl s_server` TLS tests, a fake SSH server, precision fixtures per language, CBOM schema validation, web attack tests, live tests marked `network`, ruff and CI.

### 5.2 Non-goals for v1 (all on the roadmap)
Accounts and login · payments · scheduled monitoring and email alerts · AI-written summaries · tree-sitter AST parsing · cloning from a git URL · server-side PDF · Arabic/Urdu UI · multi-host web scans · public badges · mail and STARTTLS probing · CycloneDX 1.7 output · a public leaderboard of named sites (never).

## 6. PQ Readiness Grade (rubric v1; deterministic, unit-tested)

### 6.1 Endpoint grade (one per `host:port`; this is the shareable grade)
**Step 1: the base grade comes from what a modern client gets for key exchange.**

| Key-exchange status | Meaning | Base |
|---|---|---|
| `pq_default` | A client offering X25519MLKEM768 + x25519 gets a standard PQ group (0x11EC/0x11EB/0x11ED/0x0200–0x0202) | **A** |
| `pq_supported_not_preferred` | A standard PQ group is supported, but the server picks a classical one (or preference unknown) | **B** |
| `pq_obsolete_only` | Only pre-standard Kyber (0x6399/0x639A) is supported | **C** |
| `classical_only` | TLS 1.3, but no PQ group | **D** |
| `no_tls13` | No TLS 1.3; hybrid PQ key exchange is defined only for TLS 1.3 (RFC 10024) | **F** |
| `inconclusive` / `unreachable` | Control probe failed, or PQ probes ended in RST or timeout after a retry | **Not graded ("?")**, with the reason shown |

**Step 2: caps.** Each cap that applies limits the grade. The final grade is the worst of the base and all caps.

| Cap | Trigger | Grade can be at most |
|---|---|---|
| CAP-LEGACY-TLS | TLS 1.0 or 1.1 accepted | **B** |
| CAP-LARGE-HELLO | The realistic PQ ClientHello failed twice while the control succeeded (only when that probe ran) | **C** |
| CAP-CERT-INVALID | Leaf certificate expired or not yet valid, chain untrusted, or hostname mismatch | **C** |
| CAP-SSH-NO-PQ | SSH scanned and reachable, but no `mlkem*`/`sntrup761*` key exchange offered | **C** |
| CAP-SSH-WEAK | SSH offers `diffie-hellman-group1-sha1`, `diffie-hellman-group-exchange-sha1` or `rsa1024-sha1`, or an `ssh-dss` host key | **D** |
| CAP-CERT-BROKEN | Any non-root certificate in the chain uses RSA under 2048 bits or DSA, or is signed with MD5 or SHA-1 | **F** |

Quantum-vulnerable certificate signatures (RSA or ECDSA leaf certificates) do **not** lower the grade. No publicly trusted PQ certificate exists yet, so the report says "nothing to do yet; automate renewal".

### 6.2 Code grade (private, never on a share page)
Only findings in `prod`, `config` and `manifest` contexts count. Test, example, docs, vendored, generated and minified files are listed but excluded.

| Condition (first match, worst wins) | Grade |
|---|---|
| Any critical finding at medium or high confidence (committed private key, RSA under 2048, DES/3DES/RC4, MD5/SHA-1 signatures, JWT `none`, TLS 1.0 or SSLv3 enabled, `ssh-dss`) | **F** |
| Any high finding at high confidence (RSA encryption, DH/ECDH/X25519 key agreement, pinned classical TLS/SSH group lists, AWS TLS policy without `-PQ-`) | **D** |
| Any high finding at medium confidence, or any medium finding at high confidence (signatures such as JWT RS256/ES256, ECDSA) | **C** |
| Any other quantum-vulnerable or weak finding (manifest-only, low confidence) | **B** |
| None of the above | **A**, stated as "no quantum-vulnerable cryptography found in the files we could read" |

### 6.3 Overall grade
- **Overall grade** = the worst of all graded endpoints and the code grade. Not-graded endpoints are ignored. If nothing is graded, the result is "?".
- **Share pages** show endpoint grades only.
- **The Mosca "urgent" flag** never changes a grade. It re-orders priorities only, so grades stay comparable between users.

### 6.4 Worked examples (observed 2026-12-06; the public sites are used as live tests)

| Target | Measured | Grade |
|---|---|---|
| google.com | X25519MLKEM768 preferred; TLS 1.0/1.1 accepted | **B** (legacy-TLS cap) |
| cloudflare.com | Same as above | **B** |
| A live site's apex host behind Sucuri/Cloudproxy | X25519MLKEM768 preferred at the Sucuri/Cloudproxy edge; TLS 1.0/1.1 refused | **A** expected (certificate checks confirm) |
| The same site's www host behind Cloudflare | Alert 70 to a TLS 1.3 hello (no TLS 1.3); Chrome showed TLS 1.2 + X25519 | **F** |
| github.com (+SSH) | TLS 1.3 with x25519 only (alert 40 to a PQ-only hello); SSH offers `mlkem768x25519-sha256` first | **D** |

Apex and www can sit on different infrastructure; live tests and reports always name the exact host.

## 7. Report

### 7.1 Sections, in order (HTML, Markdown and web share the same order)
1. **Header.** Targets, scan date and time (UTC), scan ID, grade badge per target, and a one-sentence verdict.
2. **The short version.** Three to five sentences, plus the top three actions with effort (config change / upgrade / provider setting).
3. **Fix these first.** One card per remediation (not per finding), each with:
   - what's wrong;
   - why it matters (one HNDL sentence);
   - **do this** (steps and config for the detected platform);
   - **check it worked** (the verify command);
   - effort;
   - a verification label: *Verified against official documentation (reviewed DATE)* or *Confirm in official docs before applying*;
   - sources.
4. **Deadlines that apply to you.** Date, rule, what it requires, days left or "in force since", source, and the "reported" label where it applies.
5. **Your website, per endpoint:**
   - key exchange: what browsers get, plus the PQ group matrix;
   - TLS versions;
   - realistic-client result;
   - certificate chain table;
   - detected platform with its evidence (for example `Server: nginx/1.24.0 (Ubuntu)`);
   - a collapsible raw probe log.
6. **Your SSH server**, if scanned. Key exchange list with PQ highlighted, host keys, software, and the macOS-client note.
7. **Your code**, if scanned. Counts by category and context, a findings table, keys and certificates found (metadata only, never key bytes), and dependencies.
8. **Cryptographic inventory.** Protocols, groups, cipher suites, certificate algorithms and SSH algorithms, presented as evidence toward PCI DSS 12.3.3 and SAMA inventory work. Points to the CBOM download.
9. **How we graded.** The rubric table, with this report's base grade and caps highlighted.
10. **Methodology and limits.** Exactly what we sent; that one IP is probed; that "inconclusive" is not "no"; that absence of findings is not proof; the knowledge-base review date.
11. **Glossary:** HNDL, hybrid key exchange, ML-KEM, ML-DSA, TLS 1.3, CBOM, Mosca.
12. **Footer.** Generator and version. The web report adds a "Get a full audit" call to action.

### 7.2 Copy guidelines
- Lead with the consequence, then the cause. Sentences of 20 words or fewer. Aim for a grade 8–9 reading level.
- Expand every acronym on first use. Say who acts: you, your hosting provider, or your CDN.
- Never call a site "quantum-safe". Say "protected against harvest-now-decrypt-later for modern browsers".
- Never claim compliance. Say "supports your PCI DSS 12.3.3 inventory; this is not a certification".
- Use absolute dates with days left ("31 Dec 2026, 25 days left"). Mark secondary sources "(reported)". No Q-Day predictions and no fear words.
- For certificates, say plainly: "Nothing to change today."
- Label every instruction with its verification level.
- Never show advice for a platform we did not detect. Unknown platforms get the generic and "ask your provider" guidance.

### 7.3 Canonical phrases (implemented in `report/copy.py`)
- **`pq_default`:** "Modern browsers connecting to {host} already use post-quantum key exchange (X25519MLKEM768). Traffic recorded today stays protected against harvest-now-decrypt-later."
- **`classical_only`:** "{host} agrees encryption keys with {group} only. Someone recording this traffic today could decrypt it once a large quantum computer exists. This is called 'harvest now, decrypt later'."
- **`no_tls13`:** "{host} does not support TLS 1.3, the only version with post-quantum key exchange. US federal systems must support TLS 1.3 by 2 Jan 2030."
- **Certificate:** "Your certificate uses {alg}, like almost every public website. No browser-trusted post-quantum certificate exists yet. Nothing to change today; make sure renewal is automated."

## 10. Scanning policy (legal and ethical)

**What we probe:**
- TLS handshakes to ServerHello or HelloRetryRequest only. The exceptions are one full handshake to read the certificate chain and one `HEAD /` request for headers.
- SSH identification line and KEXINIT only. No authentication attempts.
- Ports 443, 8443 and 22 only. About 20 connections per scan, at most 4 at a time, with 50 ms spacing.
- No exploitation, brute force, crawling or port sweeps.

**How we identify ourselves:**
- HTTP User-Agent `pqcheckup/<version> (post-quantum readiness check; +<site>/about)`.
- SSH ident `SSH-2.0-pqcheckup_<version>`.
- Egress IPs published on `/about` once deployed.

**Rate limits:**
- Per requester IP: 10 scans per hour, 30 per day.
- Per target: 30 fresh scans per day, and a 1-hour cache, so repeated requests reuse the earlier result.
- Uploads: 5 per hour. Forms: 5 per hour.

**SSH consent.** SSH scans require the checkbox "I own this host or am authorized to test it".

**Results:**
- Unlisted: 128-bit random IDs, `noindex`, no listings, no leaderboard.
- Endpoint results are kept for 90 days.
- Code findings (no snippets in web mode) are kept for 24 hours.

**Code uploads.** The uploaded archive is written to a private temp dir, read in place (never executed, never extracted to disk), and deleted in a `finally` block. A sweeper removes leftovers older than 10 minutes. Sensitive code should use the CLI or GitHub Action, where code never leaves the user's machine.

**Opt-out.** The domain owner proves control with a token at `https://<domain>/.well-known/pqcheckup-optout.txt`. The domain and its subdomains are then blocked for 2 years and their stored results deleted. Manual requests by email are honored within 1 business day. This follows the ZMap norm of verifying requests and letting them expire.

**Privacy:**
- IPs are stored only as keyed HMAC hashes for rate limiting, deleted after 24 hours.
- No third-party scripts, fonts or trackers. The only cookie is for CSRF protection.
- Lead data is kept until a deletion request.

**Third-party services.** We never use the SSL Labs API: its terms forbid commercial or public-site use without permission.

**Law.** Pakistan's PECA s.3 requires "dishonest intention" plus "unauthorized access", and systems open to the public count as authorized; there is no case law on scanning. UAE and Saudi cybercrime law were not researched. **Terms and privacy need legal review before public launch.**

## 11. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Wrong fix advice hurts trust | Only [V] entries ship as instructions; [S] entries labelled; [U] excluded; per-entry `reviewed` dates; monthly KB review; advice only for detected platforms |
| Probe false negatives or positives (middleboxes, servers ignoring an empty key_share) | Control probe first; RST or timeout means "inconclusive", never "no PQ"; realistic probe; live comparison against Chrome on the reference set |
| Scanner abuse (SSRF, DoS, internal-network scanning) | SSRF guard with IP pinning; port allowlist; per-IP and per-target limits; concurrency caps; cache |
| Complaints from scanned domain owners | Minimal probes, identification, verified opt-out, unlisted results, no public naming |
| Trust in code uploads | Never stored or executed; no snippets in web mode; CLI and Action alternative; published data handling |
| SAMA and CNSA details are secondary | Label "(reported)", link the source, tell users to confirm with their regulator |
| Knowledge goes stale (OpenSSL, CDNs and runtimes change monthly) | `reviewed` dates in the report; monthly review; live tests run weekly |

## 13. Roadmap

**v1.1 (4–6 weeks after launch)**
- Domain-ownership verification (well-known file), which unlocks multi-host web scans (up to 10) and opt-in public badges.
- Lead notification email (SMTP).
- CSV inventory export mapped to PCI 12.3.3 and SAMA.
- Fingerprints and KB entries for Sucuri, LiteSpeed, Netlify, Shopify and GitHub Pages (KB gaps today).
- `--min-grade` CI gate.

**v2**
- Accounts and login; scheduled monitoring with email alerts, including Cloudflare-style handshake-bug detection.
- Tree-sitter AST confirmation and same-file value resolution; package database seeded from CryptoDeps (Apache-2.0, with NOTICE).
- Read-only git-URL or GitHub App scanning.
- Server-side PDF.
- Opt-in AI-written summaries via the Claude API, built from findings only, never code.
- Arabic and Urdu UI.
- STARTTLS mail probes; CycloneDX 1.7 output.
