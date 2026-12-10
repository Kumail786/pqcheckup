# Post-Quantum Checkup

[![Post-quantum readiness](https://img.shields.io/badge/post--quantum-check%20your%20site-4b2fd6)](https://pqcheckup.com)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Post-quantum readiness checks for websites, SSH servers, certificates and code, in one
plain-language report.

> Status: **v0.1.0.** The hosted checker is live at https://pqcheckup.com, and the package is on
> [PyPI](https://pypi.org/project/pqcheckup/).

<!-- mcp-name: io.github.Kumail786/pqcheckup -->

## What it is
Post-Quantum Checkup tells a non-expert whether their systems are ready for post-quantum cryptography and
exactly what to change:

- **Website (TLS):** does a modern browser get hybrid post-quantum key exchange
  (X25519MLKEM768)? Which TLS versions are on? Is the certificate healthy?
- **SSH:** does the server offer `mlkem768x25519-sha256` / `sntrup761x25519-sha512`?
- **Code:** quantum-vulnerable crypto in source, configs (nginx, Apache, HAProxy, ssh,
  openssl.cnf, Terraform), dependencies and committed keys.
- **Connection graph:** a site can be post-quantum on its own domain yet still load scripts, fonts,
  frames and APIs from other origins that are not. `pqcheckup graph example.com` grades those too
  and flags the weakest link — the real connection surface, not just the front door.
- **Outputs:** an A–F PQ Readiness Grade, fixes for the platform we detect, the deadlines that
  apply (NIST IR 8547, PCI DSS 12.3.3, SAMA and others), plus HTML, JSON, CycloneDX 1.6 CBOM,
  SARIF 2.1.0 and Markdown.

The engine is open source (Apache-2.0). It runs locally as a CLI and GitHub Action (`docs/github-action.md`),
and powers the hosted web app. For how it tests and grades, start with the
[technical overview](docs/technical-overview.md).

## Quickstart (CLI)
Needs Python 3.11 or newer. [pipx](https://pipx.pypa.io/) keeps the tool in its own environment:
```sh
pipx install pqcheckup
pqcheckup scan example.com --ssh --format html,json,cbom,md --out ./pqcheckup-out
pqcheckup code ./my-repo --format sarif,md --fail-on high
pqcheckup graph example.com   # also grade the CDNs, fonts and APIs the page loads
```
Only scan hosts you own or are authorized to test. The HTML report prints cleanly to PDF from a
browser. To also run the web app locally, install the `web` extra:
`pipx install --force 'pqcheckup[web]'`.

Exit codes: 0 OK · 1 a finding at or above `--fail-on` · 2 usage error · 3 nothing scanned ·
4 internal error. Details: `docs/cli.md`.

## Use it from an AI agent (MCP)
An [MCP](https://modelcontextprotocol.io) server lets Claude Code, Claude Desktop, Cursor or any
MCP client run the check itself:
```sh
pipx install 'pqcheckup[mcp]'   # adds `pqcheckup-mcp`
uvx --with 'mcp>=2' pqcheckup mcp   # or run it without installing
```
```json
{ "mcpServers": { "pqcheckup": { "command": "pqcheckup-mcp" } } }
```
Tools: `check_website` (TLS, opt-in SSH), `check_connections` (the site plus the external origins
its page loads — CDNs, fonts, analytics, APIs — graded, weakest link flagged) and `check_code`
(local repo/zip). Public hosts only by default. Details: `docs/mcp.md`.

The server is listed in the [Glama MCP directory](https://glama.ai/mcp/servers/Kumail786/pqcheckup),
which shows its tools and quality score:

[![pqcheckup MCP server](https://glama.ai/mcp/servers/Kumail786/pqcheckup/badges/score.svg)](https://glama.ai/mcp/servers/Kumail786/pqcheckup)

## Web app (dev)
```sh
PQCHECKUP_DB_PATH=build/dev.db pqcheckup-web --port 8080
curl -s localhost:8080/healthz
```
Configuration is via `PQCHECKUP_*` environment variables; see `docs/web.md`.

## What we probe
- TLS: handshakes stop at ServerHello / HelloRetryRequest, plus one full handshake to read the
  certificate chain and one `HEAD /` request. Ports 443, 8443.
- SSH (opt-in): the identification line and KEXINIT only. No authentication attempts. Port 22.
- About 20 connections per scan, at most 4 at a time, 50 ms apart. No exploitation, brute force,
  crawling or port sweeps. User-Agent `pqcheckup/<version> (post-quantum readiness check)`.

Full details: `docs/scanning.md`.

## Ethics and opt-out
The hosted service only scans public addresses (SSRF guard with IP pinning), rate-limits by
requester and target, keeps results unlisted, and honours verified opt-outs via
`https://<domain>/.well-known/pqcheckup-optout.txt`. Code uploads are read in place, never
executed, and deleted right after the scan. Use the CLI or the GitHub Action if code must not
leave your machine.

## Development
```sh
ruff check . && ruff format --check .
pytest                                   # unit + local integration (no internet)
PQCHECKUP_REQUIRE_OPENSSL=1 pytest -rs     # fail instead of skip without OpenSSL >= 3.5
pytest -m network                        # live checks against public hosts
PQCHECKUP_LIVE_HOSTS=/path/to/live-hosts.toml pytest -m network   # plus hosts from a private file
python tools/make_golden.py              # regenerate tests/data/golden after model changes
```
TLS integration tests need OpenSSL 3.5 or newer (`PQCHECKUP_OPENSSL=/path/to/openssl`). On macOS,
`/usr/bin/openssl` is LibreSSL and is never used.

## License
Apache-2.0. See `LICENSE` and `NOTICE`.
