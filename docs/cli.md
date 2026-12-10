# Post-Quantum Checkup command line

```
pqcheckup scan [DOMAIN ...] [--ssh] [--port N] [--ssh-port N] [--code PATH] [--exclude GLOB]...
             [--format html,json,cbom,sarif,md] [--out DIR|-] [--fail-on LEVEL]
             [--shelf-life YEARS] [--horizon 2030|2035] [--frameworks sama,pci,...|all]
             [--public-only] [--no-realistic] [--no-http3] [--timeout S] [--no-snippets]
             [--quiet]
pqcheckup code PATH [--exclude GLOB]... [--format ...] [--out DIR|-] [--fail-on ...]
             [--no-snippets] [--quiet]
pqcheckup graph DOMAIN [--port N] [--max-origins N] [--public-only] [--timeout S]
pqcheckup mcp
pqcheckup --version
```

`graph` grades the site and the external origins its home page references (CDNs, fonts, analytics,
frames, APIs), then reports the weakest link. It reads the origins the HTML declares and follows one
same-site redirect; it does not run JavaScript. Terminal output only (no report files).

`mcp` runs the MCP server over stdio, the same as `pqcheckup-mcp` (see `docs/mcp.md`). It needs the
`mcp` package: install the `[mcp]` extra, or run `uvx --with 'mcp>=2' pqcheckup mcp`.

`python -m pqcheckup` works the same way.

## Examples

```sh
pqcheckup scan example.com                         # HTML + JSON in ./pqcheckup-out
pqcheckup scan example.com --ssh --format html,cbom
pqcheckup scan example.com --code . --fail-on high # CI gate
pqcheckup code ./repo --format sarif --out -       # SARIF to stdout
pqcheckup scan bank.example --frameworks sama,pci --shelf-life 10
pqcheckup graph example.com --max-origins 8        # the site + the origins its page loads
```

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `DOMAIN` | | `host`, `host:port` or a URL. IPs and private hosts are allowed unless `--public-only` |
| `--ssh` | off | Also read the SSH server's algorithm list (one connection, no login) |
| `--port` / `--ssh-port` | 443 / 22 | Ports for TLS and SSH |
| `--code PATH` | | Also scan a directory or `.zip` |
| `--exclude GLOB` | | Skip code files matching GLOB (repeatable) |
| `--format` | `html,json` | Any of `html`, `json`, `cbom`, `sarif`, `md` |
| `--out` | `./pqcheckup-out` | Output directory, or `-` to write one format to stdout |
| `--fail-on` | `none` | Exit 1 when a finding at or above this severity exists |
| `--shelf-life YEARS` | | How long your data must stay secret; flags urgent key-exchange findings |
| `--horizon` | 2030 | Year used for the urgency check (2030 or 2035) |
| `--frameworks` | `all` | Deadlines to show: `sama`, `pci`, `dora`, `eu`, `us-fed`, `uk`, `ca`, `au`, `cnsa` |
| `--public-only` | off | Refuse private, loopback and other non-public addresses |
| `--no-realistic` | off | Skip the browser-sized ML-KEM hello |
| `--no-http3` | off | Do not test HTTP/3 (QUIC over UDP), even when the site offers it. HTTP/3 never changes the grade |
| `--timeout S` | 6 | Per-probe timeout in seconds |
| `--no-snippets` | off | Leave code snippets out of every output |
| `--quiet` | off | Print nothing but errors |

At least one domain or `--code` is required for `scan`.

## Output files

| Format | File |
|---|---|
| html | `pqcheckup-report.html` (standalone, no scripts, no external resources, printable) |
| json | `pqcheckup-report.json` (report schema 1.0; local-only options are left out) |
| cbom | `pqcheckup-cbom.json` (CycloneDX 1.6) |
| sarif | `pqcheckup-results.sarif` (code findings only) |
| md | `pqcheckup-summary.md` (at most 80 lines, for `$GITHUB_STEP_SUMMARY`) |

With `--out -`, exactly one format must be requested; the terminal summary then goes to stderr.

## Terminal summary

Unless `--quiet`, Post-Quantum Checkup prints one line per target with its grade and verdict, the overall
grade, the top fix with its verification label ("Verified against official documentation
(reviewed DATE)" or "Confirm in official docs before applying") and the files written. Grades
are coloured only when the output is a terminal and `NO_COLOR` is not set. Progress lines go to
stderr.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | A finding at or above `--fail-on` exists (confidence medium or high, context endpoint/prod/config/manifest, category not PQ) |
| 2 | Usage or input error (bad flag, bad domain, rejected archive, `--out -` with several formats) |
| 3 | Nothing could be scanned (every target unreachable or blocked, or the code path is missing). Outputs are still written when a scan ran |
| 4 | Internal error. Set `PQCHECKUP_DEBUG=1` to print the traceback |

## Live tests

Tests that touch the internet are marked `network` and deselected by default. `pytest -m network`
checks a few large public sites (google.com, cloudflare.com, github.com, www.wikipedia.org). To
check further hosts without naming them in the repository, list them in a TOML file kept outside
it and set `PQCHECKUP_LIVE_HOSTS=/path/to/live-hosts.toml`; the file format is described in
`tests/helpers/live_hosts.py`. When the variable is unset, those cases are skipped.
