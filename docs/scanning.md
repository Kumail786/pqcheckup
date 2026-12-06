# What Post-Quantum Checkup sends when it checks a website or SSH server

Post-Quantum Checkup checks whether a server is ready for post-quantum cryptography by **starting** a few
secure connections and reading the server's first reply. It never logs in, never sends a password
or exploit, and never downloads pages. This page lists every connection a scan makes.

## Before connecting

- The name you enter is looked up **once**. Post-Quantum Checkup picks **one** of the returned addresses
  (IPv4 first) and uses that address for every connection in the scan. A DNS change during the
  scan cannot redirect it.
- On the hosted service, **every** address the name resolves to must be a public internet
  address. Private, loopback, link-local, carrier-grade NAT, multicast, reserved, cloud-metadata
  (169.254.169.254, 168.63.129.16, fd00:ec2::254) and IPv6 forms that hide an IPv4 address
  (IPv4-mapped, NAT64, 6to4, Teredo) are refused. The address is checked again right before each
  connection.
- The hosted service only connects to ports 443 and 8443 (HTTPS) and 22 (SSH).

## HTTPS (TLS): normally 16 connections

Most of these connections send one TLS "ClientHello" (the message every browser sends first),
read the server's first answer, and close. No encryption keys are agreed, no data is exchanged
and no web page is requested.

| # | Probe | What we send | What we learn |
|---|---|---|---|
| 1 | `control:x25519` | A TLS 1.3 hello offering only the common x25519 key exchange, without a key | Whether the server speaks TLS 1.3 at all. A server that does must answer with a "HelloRetryRequest" |
| 2 | `control:secp256r1` | Same, offering only secp256r1. **Sent only if #1 got no HelloRetryRequest** | A second chance for servers without x25519 |
| 3–5 | `version:tls1.2`, `version:tls1.1`, `version:tls1.0` | One older-style hello per version | Which old TLS versions are still switched on |
| 6–13 | `group:0x11ec` … `group:0x639a` | A TLS 1.3 hello offering exactly **one** post-quantum key exchange: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024, and the old pre-standard X25519Kyber768Draft00 and SecP256r1Kyber768Draft00 | Which post-quantum key exchanges the server supports |
| 14 | `preference` | A hello offering X25519MLKEM768 and x25519, without keys | Which of the two the server picks |
| 15 | `realistic` | A full-size hello like a current browser's: X25519MLKEM768, x25519 and secp256r1, with real keys (a fresh 1,216-byte X25519MLKEM768 key and a 32-byte x25519 key) | What a modern browser actually gets, and whether the larger hello (about 1.4 KB in total; the X25519MLKEM768 key share alone is about 1.2 KB) gets through. The private halves of these keys are thrown away; the connection is closed after the server's reply |
| 16 | certificate | A normal, fully verified TLS connection (the same trust store your system uses) | The certificate chain, whether it is trusted, and whether it matches the name. Closed right after the handshake |
| 17 | certificate (again) | **Only if #16 failed**, most often because the certificate did not verify (also when the server only accepts TLS 1.0 or 1.1, which a verified connection refuses, or #16 got no answer): the same connection without verification | The chain anyway, so the report can describe what is wrong |
| 18 | headers | One TLS connection sending `HEAD / HTTP/1.1` with `Host`, `User-Agent`, `Accept` and `Connection: close` | The `Server` and similar response headers, used to recognise the platform (for example Cloudflare, nginx or IIS) and pick the right fix. Up to 16 KB of headers is read; no page body is downloaded, redirects are never followed and cookies are discarded |

Notes:

- Probes 6–15 run only when the server speaks TLS 1.3. Hybrid post-quantum key exchange exists
  only in TLS 1.3. A server that answers TLS 1.2 without the standard "I also speak TLS 1.3"
  marker (RFC 8446 downgrade sentinel) gets no post-quantum probes.
- Every connection carries the name you entered as SNI (server name indication), as a browser's
  would. IP addresses are never sent as SNI.

## HTTP/3 (QUIC): 1 or 2 connections, only when the site offers it

Browsers can also switch to HTTP/3, which runs over QUIC (UDP) and always uses TLS 1.3. So a site
can give browsers post-quantum key exchange over HTTP/3 while its TCP connection has none. We saw
this on 6 Dec 2026 on a Cloudflare site with TLS 1.3 turned off over TCP.

When the header request (#18) returns `alt-svc: h3=...`, Post-Quantum Checkup tests HTTP/3 too:

| # | Probe | What we send | What we learn |
|---|---|---|---|
| 19 | `h3:preference` | One QUIC v1 Initial packet (1,200 bytes, over UDP) carrying a TLS 1.3 hello that offers X25519MLKEM768 and x25519 without keys, with ALPN `h3` | Which of the two the server's HTTP/3 picks. The server must answer with a HelloRetryRequest naming one |
| 20 | `h3:pq` | **Only if #19 picked x25519 or was refused**: the same, offering only the standard post-quantum groups | Whether HTTP/3 supports post-quantum key exchange at all |

Notes:

- The address is the one pinned for the whole scan. The UDP port comes from `alt-svc`; only ports
  443 and 8443 (or the port you are scanning) are tested. HTTP/3 offered on another host is never
  contacted, and the report says it was not tested.
- If the server does not answer, the same hello is sent again after 1 and 2 seconds (fresh packet
  numbers), and the probe gives up after 3 seconds. A QUIC "Retry" is followed once, with the
  server's token. After the server's reply Post-Quantum Checkup sends one QUIC `CONNECTION_CLOSE` and stops.
  The handshake is never completed and no HTTP request is sent over QUIC.
- If UDP is blocked or the answer is unclear, the report says "We could not test HTTP/3" and gives
  the reason. The scan carries on.
- **HTTP/3 never changes the grade.** APIs, older apps and networks that block UDP still use TCP,
  so the grade stays based on the TCP result. The report shows the HTTP/3 result next to it:
  - `TLS-H3-PQ-ONLY`: HTTP/3 gets post-quantum key exchange, the TCP connection does not.
  - `TLS-H3-CLASSICAL`: HTTP/3 gets classical key exchange (the TCP result is shown as usual).
  - `TLS-H3-ADVERTISED`: HTTP/3 is offered, the TCP result is not post-quantum, and HTTP/3 could
    not be tested.
- Turn it off with `pqcheckup scan --no-http3`; then no UDP is sent at all.

## SSH: 1 connection, only when you ask for it

| # | Probe | What we send | What we learn |
|---|---|---|---|
| 21 | ssh | Connect to port 22. Read the server's identification line (up to 20 lines of 255 bytes). Send ours: `SSH-2.0-pqcheckup_0.1.0`. Read the server's algorithm list (KEXINIT, at most 35,000 bytes). Close. | The SSH software (when the server names it), and whether it offers post-quantum key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) |

Post-Quantum Checkup **never** sends its own algorithm list, so no key exchange starts and no
authentication is ever attempted. The hosted service scans SSH only after you confirm you own the
host or are authorised to test it.

## How many connections, and how fast

- **Typical scan:** 16 connections for HTTPS (14 short probes, 1 certificate check, 1 header
  request), plus 1 QUIC connection when the site offers HTTP/3 (17 in all), plus 1 for SSH when
  requested.
- **Most a scan can make:** 21 different connections (both control probes, the second
  certificate connection, both HTTP/3 probes and SSH). A short TCP probe that gets no answer, a
  reset or an unreadable answer is retried once after 300 ms. A clear refusal ("alert") is never
  retried. HTTP/3 probes resend their hello instead, as described above.
- **Pacing:** at most **4 connections open at once** (TCP and UDP together), and at least
  **50 ms** between the start of one connection and the next.
- **Time limits:** each connection gives up after 6 seconds (the default), and the whole scan of
  one address stops after 45 seconds. Probes that did not run in time are reported as "skipped",
  never guessed.
- **Several sites:** the command line scans up to three different sites at a time. The same site
  is never scanned twice at once.

## How we identify ourselves

- HTTP `User-Agent`: `pqcheckup/0.1.0 (post-quantum readiness check)`. The hosted service adds a
  link to its `/about` page.
- SSH identification line: `SSH-2.0-pqcheckup_0.1.0`.
- The short TLS probes cannot carry a user agent (TLS has no such field). They are ordinary
  ClientHello messages.
- The hosted service publishes the IP addresses it scans from on its `/about` page.

## What Post-Quantum Checkup never does

- No logins, passwords or authentication attempts (TLS or SSH).
- No exploits, fuzzing or deliberately malformed traffic. Every message is a standard TLS, QUIC
  or SSH message.
- No crawling, no following links or redirects, no downloading pages.
- No port sweeps: only the ports listed above (for HTTP/3, only the UDP port the site names).
- No third-party scanning services. All probes come from Post-Quantum Checkup itself.

## How the answers become a result

| Result | Meaning |
|---|---|
| `pq_default` | A modern browser gets a standard post-quantum key exchange (for example X25519MLKEM768) |
| `pq_supported_not_preferred` | The server supports one, but picks a classical key exchange |
| `pq_obsolete_only` | Only the pre-standard Kyber draft is supported |
| `classical_only` | TLS 1.3, but no post-quantum key exchange |
| `no_tls13` | No TLS 1.3, so hybrid post-quantum key exchange is impossible |
| `inconclusive` | The server or a firewall gave no clear answer, even after a retry |
| `unreachable` | No connection could be opened |

A "HelloRetryRequest" naming a key exchange means the server supports it; TLS 1.3 requires this
answer (RFC 8446 §4.1.4). A refusal (alert 40 or 71) means it does not, once TLS 1.3 itself has been
confirmed. Silence, resets and garbled answers are never counted as "not supported". They make
the result `inconclusive`.
