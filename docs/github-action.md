# Post-Quantum Checkup GitHub Action

Run Post-Quantum Checkup on every push or pull request. The action scans your repository for quantum-vulnerable cryptography, committed keys, classical-only TLS configs and old crypto libraries. It can also check your public domains. It writes SARIF for GitHub code scanning, a Markdown summary for the job page, and JSON.

## Quick start

There is no release tag yet: use `@main`, or pin a commit SHA for repeatable builds.

```yaml
name: Post-Quantum Checkup
on: [push, pull_request]

permissions:
  contents: read

jobs:
  pqcheckup:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - id: pqcheckup
        uses: Kumail786/pqcheckup@main   # or pin a commit SHA
        with:
          path: .
          fail-on: high
```

The step fails when there is a finding at or above `fail-on`. To report without failing, set `fail-on: none`.

## Upload to GitHub code scanning

```yaml
jobs:
  pqcheckup:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # needed to upload SARIF
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - id: pqcheckup
        uses: Kumail786/pqcheckup@main
        with:
          path: .
          fail-on: none          # let code scanning show the alerts instead of failing
          exclude: |
            tests/**
            vendor/**
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && steps.pqcheckup.outputs.sarif != ''
        with:
          sarif_file: ${{ steps.pqcheckup.outputs.sarif }}
          category: pqcheckup
```

Findings then appear under **Security → Code scanning**, and on pull requests as annotations.

## Check domains too

```yaml
      - uses: Kumail786/pqcheckup@main
        with:
          path: .
          domains: example.com api.example.com:8443
          ssh: false
          fail-on: high
```

Only scan hosts you own or are authorized to test. Set `ssh: true` only with that authorization. The scan reads the SSH version and key-exchange list and never logs in.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan. Empty string = domains only |
| `domains` | empty | Space-separated `host`, `host:port` or URLs |
| `ssh` | `false` | Also check SSH (port 22) on the domains |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low` or `none` |
| `formats` | `sarif,md,json` | Any of `html,json,cbom,sarif,md`. `json` is always added (the `grade` output reads it) |
| `out` | `pqcheckup-out` | Output directory |
| `exclude` | empty | Newline-separated globs to skip |

## Outputs

| Output | Meaning |
|---|---|
| `sarif` | Path of `pqcheckup-results.sarif`, or empty when SARIF was not requested |
| `grade` | Overall PQ Readiness Grade: `A`, `B`, `C`, `D`, `F` or `?` |

The Markdown summary (`pqcheckup-summary.md`) is appended to the job summary page.

## Exit codes

The step exits with Post-Quantum Checkup's own code:

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | A finding at or above `fail-on` |
| 2 | Usage or input error |
| 3 | Nothing could be scanned |
| 4 | Internal error |

## Keep artifacts

```yaml
      - uses: actions/upload-artifact@v7
        if: always()
        with:
          name: pqcheckup
          path: pqcheckup-out/
```

## How it runs

The action is a composite action. It sets up Python 3.12, installs Post-Quantum Checkup from the action's own checkout, and runs `pqcheckup code` (or `pqcheckup scan … --code` when `domains` is set). Inputs reach the script only as environment variables and are never pasted into it, so an input value cannot run commands. No source code leaves the runner. Code snippets go only into the SARIF and JSON written to `out`.
