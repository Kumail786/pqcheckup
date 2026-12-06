# How Post-Quantum Checkup grades (rubric v1)

The rubric lives in one place: `pqcheckup/risk/grading.py` (`RUBRIC_BASE`, `RUBRIC_CAPS`,
`RUBRIC_CODE`). The HTML report and the web `/about` page render those lists, so this page and
the product can never disagree. Grades are deterministic and covered by `tests/risk/test_grading.py`.

## Endpoint grade (one per `host:port`)

**Step 1: base grade from what a modern client gets for key exchange.**

| Status | Meaning | Base |
|---|---|---|
| `pq_default` | A client offering X25519MLKEM768 and x25519 gets a standard post-quantum group | A |
| `pq_supported_not_preferred` | A standard post-quantum group works, but the server picks a classical one | B |
| `pq_obsolete_only` | Only pre-standard Kyber (0x6399/0x639A) works | C |
| `classical_only` | TLS 1.3 works, but no post-quantum group | D |
| `no_tls13` | No TLS 1.3, so hybrid key exchange (RFC 10024) is impossible | F |
| `inconclusive` / `unreachable` | Not graded ("?"); the reason is shown | ? |

**Step 2: caps.** The final grade is the worst of the base and every cap that applies.

| Cap | Triggered by finding | At most |
|---|---|---|
| CAP-LEGACY-TLS | `TLS-LEGACY-VERSION` (TLS 1.0 or 1.1 accepted) | B |
| CAP-LARGE-HELLO | `TLS-PQ-LARGE-HELLO-FAIL` (realistic hello failed, control worked) | C |
| CAP-CERT-INVALID | `CERT-EXPIRED`, `CERT-NOT-YET-VALID`, `CERT-UNTRUSTED`, `CERT-NAME-MISMATCH` | C |
| CAP-SSH-NO-PQ | `SSH-KEX-CLASSICAL` | C |
| CAP-SSH-WEAK | `SSH-KEX-WEAK`, `SSH-HOSTKEY-DSS` | D |
| CAP-CERT-BROKEN | `CERT-WEAK` (non-root RSA < 2048, DSA, MD5 or SHA-1 signature) | F |

Classical certificate signatures (`CERT-QV-SIG`) never lower the grade: no browser-trusted
post-quantum certificate exists yet, so the report says "Nothing to change today".

SSH findings use the endpoint's `host:port` as their target, so SSH caps apply to that endpoint.

HTTP/3 (QUIC) never changes the grade. The base grade always comes from the TCP connection,
because APIs, older apps and networks that block UDP still use it. The HTTP/3 result is shown
next to the grade as an info note (`TLS-H3-PQ-ONLY`, `TLS-H3-CLASSICAL` or `TLS-H3-ADVERTISED`;
see [scanning.md](scanning.md)). None of them is in a cap.

## Code grade (private; never on a share page)

Only `prod`, `config` and `manifest` findings count; `PQ` and `SYM` findings are ignored.
The first matching row wins.

| Condition | Grade |
|---|---|
| Any critical finding at medium or high confidence | F |
| Any high finding at high confidence | D |
| Any high finding at medium confidence, or medium finding at high confidence | C |
| Any other QV-*, WEAK or SECRET finding | B |
| None of the above | A |

## Overall grade

The worst of all graded endpoints and the code grade. Not-graded endpoints are ignored; if
nothing is graded the result is "?".

## Risk score and urgency (ordering only)

```
risk_score = min(100, round(SEV * CAT * CONF * CTX) + (15 if urgent else 0))
SEV  critical 100, high 75, medium 50, low 25, info 5
CAT  QV-KEX 1.0, WEAK 1.0, SECRET 1.0, HYGIENE 0.9, QV-UNK 0.7, QV-SIG 0.6 (0.85 long-lived),
     SYM 0.3, PQ 0
CONF high 1.0, medium 0.8, low 0.5
CTX  endpoint/prod/config 1, manifest 0.8, vendored/generated/minified 0.5, test/example 0.4,
     docs 0.2
```

`urgent` (Mosca's inequality) is set only for `QV-KEX` findings when `--shelf-life` is given:
`shelf_life + effort_years > years until 31 Dec <horizon>`, where effort comes from the first
remediation (config/provider 0.25, upgrade 1, replace 2; default upgrade). On 6 Dec 2026 with
horizon 2030 there are 4.07 years left: a 3-year shelf life with a config fix is not urgent,
a 5-year shelf life is. The urgent flag re-orders findings and actions; it never changes a grade.

Findings sort by `(-risk_score, -severity, rule_id, path, line)`. "Top actions" group findings
by their first remediation, rank groups by their highest score and keep three. Info-level
findings and "nothing to change today" advice are left out of top actions.

## Remediation selection

For each finding: take knowledge entries whose `applies_to` lists the rule id; keep those whose
platform was detected (and whose `when` version condition holds; an unknown version counts as
holding); order by layer (cdn, load_balancer, web_server, tls_library, os, ssh_server,
hosting); keep three. If none remain, use up to two generic entries (`platforms = ["*"]`).
`TLS-NO-TLS13` always starts with `tls.enable_tls13`. Advice is never shown for a platform that
was not detected.

## Deadlines

Deadlines are filtered by `--frameworks` and by the categories the findings touch (`kex`, `sig`,
`tls_version`; `inventory` always applies). Days left are counted from the scan date.
Secondary sources are labelled "(reported)".
