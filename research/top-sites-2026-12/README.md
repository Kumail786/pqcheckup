# Post-quantum key exchange on the top 1,000 websites (December 2026)

The data and code behind
[Post-quantum front doors, classical side doors](https://pqcheckup.com/research/post-quantum-top-1000).

We took the top 1,000 domains of the [Tranco list `648YX`](https://tranco-list.eu/list/648YX/1000000)
(a research ranking averaging five popularity sources over 30 days, to 7 December 2026), fetched
each home page, and graded the key exchange of the site **and of every server its home page makes
the browser connect to**.

## Files

| File | What it is |
|---|---|
| `tranco-648YX-top1000.csv` | The input list (rank, domain). |
| `scan.py` | Fetches home pages and scans every unique server once. Resumable. |
| `analyze.py` | Turns the raw results into `summary.json` and `sites.json`. Definitions are in its docstring. |
| `verify.py` | Re-checks servers with OpenSSL, a separate TLS implementation, using a Chrome-like offer. |
| `publish.py` | Builds the web page's numbers; re-verifies every server the page names and refuses on disagreement. |
| `pages.jsonl` | One line per domain: outcome, landing host, and every origin its HTML connects to (with how it was referenced). |
| `endpoints.jsonl` | One line per server (host:port): key-exchange verdict, negotiated group, grade, detected platform. |
| `endpoints-retest.jsonl` | An independent earlier scan of the same servers, used for the repeatability check. |
| `summary.json`, `sites.json` | Aggregates and per-website results. |
| `verify.json`, `verify-sites-sample.json` | OpenSSL cross-checks: every named server, and a random sample (seed 648) of website verdicts. |

## Reproduce

From the repository root, with the package installed (`pip install -e .`) and OpenSSL 3.5 or
newer for `verify.py`:

```sh
python research/top-sites-2026-12/scan.py        # ~10 minutes; resumes if interrupted
python research/top-sites-2026-12/analyze.py
python research/top-sites-2026-12/publish.py     # needs OpenSSL >= 3.5 (set the path in verify.py)
```

Results will differ a little: sites change, and CDNs answer differently by region and over time.

## Definitions

- **Website**: a domain whose home page returned 2xx HTML over HTTPS (the bare domain, then
  `www.`, following same-site redirects). Infrastructure names, redirects to another domain, bot
  walls and unreachable domains are excluded and counted in `summary.json`.
- **Connections**: every server the home page HTML loads (scripts, styles, fonts, images, frames,
  media), asks the browser to connect to ahead of time (preconnect, preload), or submits forms to.
  `dns-prefetch`-only hints are excluded: they open no connection. This is
  `pqcheckup.net.discover`, the same code as the [connection graph](https://pqcheckup.com/graph).
  JavaScript is not run, so every count is a **lower bound**.
- **Post-quantum**: a browser-like ClientHello offering `X25519MLKEM768` next to classical groups
  negotiated the hybrid (`pq_default`). Anything else that answered is what a browser gets:
  classical.
- **Unknown**: unreachable, inconclusive, or **inconsistent** (the verdict differed from the
  retest: a mixed server fleet behind one name). Unknown is never counted either way.
- **Third party**: a different registrable domain per the Public Suffix List.

## Limits

One vantage point, one moment. Sites unreachable from that vantage point are missing. Key
exchange only: certificates are not graded (forging one needs a quantum computer at the moment
of the attack, and no browser-trusted post-quantum certificate exists yet).

## Corrections

Found something wrong? Please [open an issue](https://github.com/Kumail786/pqcheckup/issues).
