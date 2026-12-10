# Technical overview

The website explains Post-Quantum Checkup in plain words. This page is the same story for
engineers: what we test, how the grade is computed, what we cannot see, and where each part lives
in the code. The deeper references are [scanning.md](scanning.md) (every connection we make),
[grading.md](grading.md) (the rubric) and [rules.md](rules.md) (the code scanner).

## What "ready" means

Two different parts of TLS use public-key cryptography that a large quantum computer could break:

- **Key exchange** agrees the session keys. Traffic recorded today can be decrypted later if the
  key exchange is broken later ("harvest now, decrypt later"). This is the urgent part.
- **Signatures** (certificates) prove who the server is. A forged signature only helps an attacker
  at the moment of the connection, so it cannot be recorded now and broken later.

Post-Quantum Checkup grades a website mainly on key exchange: does a modern browser get a
standard hybrid post-quantum group in TLS 1.3? In practice that is `X25519MLKEM768` (codepoint
`0x11EC`), which combines X25519 with ML-KEM-768 (NIST FIPS 203). Both must be broken to read
the traffic. Current Chrome, Edge and Firefox offer it by default.

Classical RSA or ECDSA certificates do **not** lower the grade. No browser-trusted post-quantum
certificate exists yet, so the report says "Nothing to change today" and points at automated
renewal and a key inventory instead.

## What a check looks like

This is the sample on the home page, as the handshakes actually go:

```
example.com:443
→ ClientHello        offers X25519MLKEM768, X25519
← HelloRetryRequest  selects X25519MLKEM768 (0x11EC)        post-quantum hybrid
↔ HTTP/3 (QUIC)      X25519MLKEM768                          post-quantum
· Certificate        ECDSA P-256                             classical, nothing to change today
= Grade A            key exchange is post-quantum by default
```

## What a website check sends

Short version (full table in [scanning.md](scanning.md)):

- The name is resolved once and **one** address is pinned for the whole scan. On the hosted
  service every resolved address must be public; private, loopback and cloud-metadata ranges are
  refused and re-checked before each connection.
- About 16 TCP connections: a control hello, one TLS 1.3 hello per post-quantum group (8 groups,
  including the two pre-standard Kyber drafts), a preference test (X25519MLKEM768 vs x25519), a
  browser-sized hello with a real ML-KEM-768 key share, TLS 1.0/1.1/1.2 version tests, one
  verified connection for the certificate chain and one `HEAD /` for the server headers.
- Most hellos stop at the server's first reply. No keys are agreed and no page is downloaded.
- HTTP/3: one or two QUIC Initial packets, only when `alt-svc` advertises `h3`. Shown in the
  report, **never** used for the grade.
- SSH (optional, port 22): reads the identification line and KEXINIT, then closes. We never send
  our own algorithm list, so no key exchange or login starts.
- Pacing: at most 4 connections open at once, at least 50 ms apart, 6 s per connection, 45 s per
  address. At most 21 connections in total. Ports 443, 8443 and 22 only on the hosted service.

## How the grade is computed

The rubric lives in `pqcheckup/risk/grading.py`, and the report, the `/about` page and
[grading.md](grading.md) all render it from there.

1. **Base grade** from what a client offering X25519MLKEM768 and x25519 gets: A (post-quantum by
   default), B (supported but not preferred), C (only pre-standard Kyber), D (TLS 1.3, classical
   only), F (no TLS 1.3). Inconclusive or unreachable results are "?", with the reason.
2. **Caps** can only lower it: TLS 1.0/1.1 accepted (at most B), browser-sized post-quantum hello
   dropped (C), invalid certificate (C), SSH without post-quantum key exchange (C), weak SSH (D),
   broken certificate in the chain (F).

"Inconclusive" is never counted as "not supported": silence, resets and garbled answers are
retried once and then reported as inconclusive.

## What we cannot see

- **The CDN-to-origin hop.** We test what visitors get from the first server that answers, often
  a CDN. The link from the CDN to your own server is separate; the report names the setting to
  check.
- **Other addresses.** We test one IP per host. Large sites may run different software behind
  other addresses.
- **Anything behind a login**, and anything a page loads only from JavaScript.

## Third-party servers

The "Third parties" check (`pqcheckup graph`, `pqcheckup/net/graph.py`) fetches the home page
(up to 512 KB of HTML, following up to two same-site redirects) and extracts the servers it names:
scripts, styles, fonts, images, frames, media, preconnect and preload hints, and form targets
(`pqcheckup/net/discover.py`). `dns-prefetch`-only hosts are left out because they open no
connection. Same-site vs third-party uses the Public Suffix List. Each server is graded with the
same engine as a normal check (12 servers on the hosted service), and the weakest grade is shown.
JavaScript is not run, so every count is a minimum.

## Code check

The code scanner (`pqcheckup/code/`, rules in `pqcheckup/rules/`) reads Python,
JavaScript/TypeScript, Java/Kotlin, Go, C#, PHP, Ruby, Rust, C/C++ and Swift, plus config files,
dependency manifests and key files. It finds quantum-vulnerable cryptography (RSA, elliptic
curves, Diffie-Hellman), cryptography that is broken already (MD5 or SHA-1 signatures, DES, RC4,
ECB, old TLS) and post-quantum algorithms already in use (ML-KEM, ML-DSA, SLH-DSA).

- Rules are patterns run on source with comments blanked out; confidence drops when the library
  import is missing, and severity is capped outside production code. See [rules.md](rules.md).
- Only production, config and manifest findings count toward the code grade (A–F, private,
  never on a share page).
- On the hosted service the zip is read in place, never unpacked to disk or run, and deleted when
  the check ends. Results hold file names, line numbers and rule ids, never code, and are deleted
  after 24 hours. `pqcheckup code .` runs the same scanner locally.

## Fixes and deadlines

- **Fixes** come from `pqcheckup/knowledge/remediation.toml`: entries for 25 platforms (web
  servers, CDNs, clouds, load balancers, operating systems and SSH servers). The platform is
  detected from response headers, the certificate issuer and the SSH banner (`fingerprints.toml`),
  and advice is never shown for a platform we did not detect. Each fix is labelled "Verified
  against official documentation" or "Confirm in official docs before applying", and most carry a
  command to confirm it worked.
- **Deadlines** come from `pqcheckup/knowledge/compliance.toml`, each with its sources. Dates from
  secondary sources are marked "reported". Days left are counted from today's UTC date.
- **Urgency**: if you say how long your data must stay secret, key-exchange findings can be
  flagged urgent (Mosca's inequality). This changes the order of the fixes, never the grade.

## Outputs

| Output | What it is |
|---|---|
| HTML report | The full report: summary, fixes, deadlines, every probe, certificate chain, inventory, rubric, limits |
| JSON | Every probe result and finding, machine-readable |
| CBOM | Cryptography Bill of Materials, CycloneDX 1.6, toward PCI DSS 12.3.3 or SAMA inventory work |
| SARIF | Code findings for GitHub code scanning and other tools |
| Markdown | A short summary (at most 80 lines) for CI job summaries, pull requests and tickets |
| Badge | An SVG grade badge that updates when the site is checked again |
| Watch | A Slack, Discord or webhook message when a site's grade changes |

## Ways to run it

- **Website:** [pqcheckup.com](https://pqcheckup.com), free, no sign-up.
- **Command line:** `pipx install pqcheckup`, then `pqcheckup scan example.com` or
  `pqcheckup code .`. See [cli.md](cli.md).
- **GitHub Action:** fail a build on findings at or above a severity, or upload SARIF to code
  scanning. See
  [github-action.md](github-action.md).
- **MCP server:** `pqcheckup mcp` gives AI assistants three read-only tools. See [mcp.md](mcp.md).
- **Self-hosted web app:** see [web.md](web.md).

## Data on the hosted service

Website results are unlisted links, deleted after 90 days. Code uploads are deleted when the
check ends and code results after 24 hours. IP addresses are stored only as keyed hashes for rate
limiting, deleted after 24 hours. One cookie protects the forms; visits are counted by country
without storing the IP. There are no third-party scripts. See the
[privacy notice](https://pqcheckup.com/privacy).

## Not a certification

A result describes what we could observe at one time, from outside. It supports inventory and
planning work (for example PCI DSS 12.3.3 or SAMA); it does not certify anything.
