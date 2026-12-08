# Post-Quantum Checkup web app

The web app (`pqcheckup-web`) is a small FastAPI service: a landing page with the endpoint check, a private code upload, an audit request form, a verified opt-out, and an about page with the grading rubric and probe list. It uses the same engine as the CLI through `ScannerPort` (`pqcheckup/ports.py`). Data lives in one SQLite file.

## Run locally

```sh
python -m venv .venv && .venv/bin/pip install -e ".[web,dev]"
PQCHECKUP_DB_PATH=build/dev.db .venv/bin/pqcheckup-web --port 8080
# open http://127.0.0.1:8080
```

In development the secret key is random per process (a warning is logged), cookies are not `Secure`, and there is no HSTS. To scan a local test server (for example `openssl s_server`), set `PQCHECKUP_ALLOW_PRIVATE_TARGETS=1`. Never set it in production; the app refuses to start if you do.

Tests: `.venv/bin/pytest tests/web -m "not integration"` (fakes only) and `.venv/bin/pytest tests/web -m "integration and not network"` (real engine, needs OpenSSL >= 3.5 for the s_server test).

## Routes

| Path | What it does |
|---|---|
| `GET /` | Domain form: port 443/8443, optional SSH (needs the "I am authorized" box), situation and data shelf-life |
| `POST /scan` | CSRF, target validation, blocklist, rate limits, DNS pre-check, 1-hour cache, then `303 /r/{id}` |
| `GET /r/{id}` | Shareable result (no code findings ever). Pending pages poll `/api/r/{id}/status` |
| `POST /r/{id}/situation` | Re-filters deadlines from the cached raw result, no new network scan |
| `GET /r/{id}/report.html`, `report.json`, `cbom.json` | Downloads (HTML is a sandboxed attachment) |
| `GET /code`, `POST /code` | Private zip upload (20 MB). Results at `/c/{id}`, deleted after 24 hours |
| `GET /c/{id}/…` | Same downloads plus `results.sarif` |
| `GET /audit`, `POST /audit` | Audit request form (honeypot, consent, rate limit) |
| `GET /opt-out`, `POST /opt-out`, `POST /opt-out/verify` | Owner opt-out via `/.well-known/pqcheckup-optout.txt` |
| `GET /about`, `/terms`, `/privacy` | Rubric, probes, scanner identity; legal pages are drafts |
| `GET /healthz` | `{"status","db","workers","version"}`; 503 when the database is unavailable |
| `GET /robots.txt`, `/.well-known/security.txt` | Crawler rules and security contact |

## Settings (environment)

| Variable | Default | Notes |
|---|---|---|
| `PQCHECKUP_ENV` | `development` | `production` turns on strict checks, `Secure` cookies, HSTS, Origin checks |
| `PQCHECKUP_SECRET_KEY` | random (dev) | Required in production, at least 32 characters. Signs CSRF tokens and hashes IPs |
| `PQCHECKUP_PUBLIC_URL` | `http://localhost:8080` | Origin only. Must be `https://` in production |
| `PQCHECKUP_DB_PATH` | `./build/pqcheckup.db` | SQLite file (WAL mode) |
| `PQCHECKUP_TMP_DIR` | system temp | Upload temp dirs (`pqcheckup-up-*`, mode 0700) |
| `PQCHECKUP_WORKERS` / `PQCHECKUP_MAX_QUEUE` | `4` / `50` | Scan threads; queued+running cap, then 503 |
| `PQCHECKUP_CACHE_TTL_S` | `3600` | Repeat scans of a target within this window reuse the stored raw result |
| `PQCHECKUP_RATE_SCAN_HOUR` / `_DAY` | `10` / `30` | Per IP (HMAC-hashed; IPv6 per /64, IPv4-mapped IPv6 as IPv4) |
| `PQCHECKUP_RATE_TARGET_DAY` | `30` | Fresh scans per target per day (cache hits do not count) |
| `PQCHECKUP_RATE_UPLOAD_HOUR` / `PQCHECKUP_RATE_FORM_HOUR` | `5` / `5` | Per IP |
| `PQCHECKUP_MAX_UPLOAD_MB` | `20` | Zip size limit; `/code` body limit is this plus 1 MB, everything else 16 KB |
| `PQCHECKUP_RESULT_RETENTION_DAYS` / `PQCHECKUP_CODE_RETENTION_HOURS` | `90` / `24` | Cleanup runs every 10 minutes |
| `PQCHECKUP_MONITOR_ENABLED` | on | Re-check watched sites and alert their webhook on a grade change (runs in the cleanup thread) |
| `PQCHECKUP_MAX_WATCHES` | `500` | Cap on active watches across the service |
| `PQCHECKUP_GRAPH_ENABLED` | on | Offer the connection-graph scan (`/graph`): the site plus the external origins its page loads |
| `PQCHECKUP_MAX_GRAPH_ORIGINS` | `12` | Most external origins one connection-graph scan will grade |
| `PQCHECKUP_GEO_ENABLED` | on | Count visits per country: look up an approximate country from the request IP in memory (bundled DB-IP database) and keep only an aggregate tally. No IP is stored. `pqcheckup-admin stats` shows the counts |
| `PQCHECKUP_CODE_MEMORY_MB` | `384` | Address-space cap of the code-scan child process (Linux only; `0` = no cap) |
| `PQCHECKUP_TRUST_PROXY` | `none` | `fly` trusts `Fly-Client-IP`; `local` trusts the last `X-Forwarded-For` entry from a reverse proxy on a loopback or private address (Caddy on our own server); any other header is ignored |
| `PQCHECKUP_CONTACT_EMAIL` | empty | Required in production (security.txt, about page) |
| `PQCHECKUP_SCANNER_IPS` | empty | Comma-separated egress IPs shown on /about |
| `PQCHECKUP_AUDIT_CHECKOUT_URL` | empty | Optional https payment link (for example a hosted checkout page) shown on the page after an audit request |
| `PQCHECKUP_ALLOW_PRIVATE_TARGETS` | off | Dev/test only; refused in production |
| `PQCHECKUP_SYNC_JOBS` | off | Run jobs inline (tests); refused in production |
| `PQCHECKUP_LOG_LEVEL` | `INFO` | Logs hold method, route template, status and time only |

## Security controls (summary)

- **Targets:** input is NFKC-normalized and IDNA-encoded before any check, so full-width forms such as `127.０ｘ１` are caught. IP literals (including `inet_aton` forms such as `127.1` or `0x7f.1`), single labels, reserved TLDs (`localhost`, `internal`, `local`, `test`, `example`, `onion`, `arpa`, `home`, `lan`, `corp`, `invalid`) and ports other than 443/8443 return 400. Names that resolve to any private, loopback, link-local, CGNAT, metadata or other reserved address return 400 before queueing; the engine checks and pins the address again at scan time.
- **Blocklist:** a verified opt-out blocks the domain and all subdomains for two years and deletes stored results.
- **Forms:** signed double-submit CSRF cookie (`HttpOnly`, `SameSite=Strict`) plus an Origin check in production.
- **Headers:** a strict CSP (`default-src 'none'`; scripts, styles and fonts only from `/static`, so `font-src 'self'`), `nosniff`, `Referrer-Policy: same-origin` (no referrer to other sites; `no-referrer` would make browsers send `Origin: null` on our own forms), `DENY` framing, COOP, and HSTS in production. They are set on every response, including errors. Result pages are `noindex` and `no-store`.
- **Uploads:** the copy is streamed with a byte counter and checked for zip magic. The whole code scan (`open_zip` with its entry, size and ratio limits, `scan_code` and `build_report`) then runs in a separate `spawn` child process. The server kills the child after 135 s (the 120 s engine budget plus a grace period), or when the app stops. On Linux the child caps its address space (`RLIMIT_AS`, `PQCHECKUP_CODE_MEMORY_MB`), and `RLIMIT_CPU` backs up the wall-clock limit. The child answers in JSON (never pickle), capped at 16 MB, and the server re-parses that JSON before storing it. A slow or hostile zip therefore cannot hold the server's GIL or memory. Each job deletes its temp dir in `finally`, and a failed submission removes it at once. A sweeper removes leftovers older than 10 minutes. Snippets are never stored.
- **Privacy:** no raw IPs are stored (only HMAC hashes for rate limiting, and an in-memory country lookup that keeps only an aggregate per-country count). Lead data is never logged. Control characters are stripped from form fields when they arrive, and again when `pqcheckup-admin` prints them. There are no third-party scripts or fonts, and no third-party analytics service: the only analytics is the in-memory per-country counter above, and the three typefaces (Instrument Sans, Instrument Serif, JetBrains Mono; SIL Open Font License 1.1) are self-hosted as latin-subset WOFF2 files in `pqcheckup/web/static/fonts/`, next to their `OFL-*.txt` licences. The country lookup uses the bundled DB-IP IP-to-Country Lite database (CC BY 4.0; see `pqcheckup/web/data/README.md`); no visitor IP is sent anywhere.

## Admin CLI

```sh
pqcheckup-admin leads list                       # newest first
pqcheckup-admin leads delete 12 [--yes]          # one audit request, on request
pqcheckup-admin results delete <scan-id or link> [--yes]  # one result and its cached copies
pqcheckup-admin leads export --csv --out leads.csv   # file mode 600, formula-safe cells
pqcheckup-admin blocklist add example.com        # manual opt-out: also deletes stored results
pqcheckup-admin blocklist remove example.com
pqcheckup-admin blocklist list
pqcheckup-admin stats
pqcheckup-admin purge [--domain example.com]
```

`--db` defaults to `$PQCHECKUP_DB_PATH`. On the server: `docker compose --env-file /srv/pqcheckup/pqcheckup.env -f deploy/vm/compose.yaml exec app pqcheckup-admin stats` (from `/srv/pqcheckup/app`).

## Container

```sh
docker build -t pqcheckup .
docker run --rm -p 8080:8080 -e PQCHECKUP_ENV=development -v pqcheckup-data:/data pqcheckup
```

The image is `python:3.13-slim` with the package installed (`.[web]`). `docker-entrypoint.sh` starts as root only to `chown` `/data` (Fly volumes mount owned by root), then `exec setpriv` to uid/gid 10001. The database is `/data/pqcheckup.db`.

## Deploying to Fly.io (owner steps, not run by CI)

Nothing here has been run. These are the steps for the owner when v1 is ready.

1. Install `flyctl` and log in: `fly auth login`.
2. Create the app without deploying, keeping the committed `fly.toml`:
   `fly launch --no-deploy --copy-config --name pqcheckup` (change `app` / `primary_region` in `fly.toml` first if needed).
3. Create the volume in the same region (one volume, one machine):
   `fly volumes create pqcheckup_data --region fra --size 1`
4. Set secrets:
   ```sh
   fly secrets set PQCHECKUP_SECRET_KEY="$(openssl rand -hex 32)" \
     PQCHECKUP_PUBLIC_URL="https://pqcheckup.example" \
     PQCHECKUP_CONTACT_EMAIL="security@pqcheckup.example"
   ```
5. Deploy: `fly deploy`, then make sure exactly one machine runs: `fly scale count 1`.
6. Point the domain at Fly (`fly certs add pqcheckup.example`), then check:
   `curl -sI https://pqcheckup.example/ | grep -i content-security-policy` and `curl -s https://pqcheckup.example/healthz`.
7. Optional: find the egress IPs (`fly ips list`, or the outgoing IP seen by a test server), set `PQCHECKUP_SCANNER_IPS`, and redeploy so `/about` lists them.
8. Backups: `fly ssh sftp get /data/pqcheckup.db` (copy while traffic is low, or use `sqlite3 /data/pqcheckup.db ".backup /data/backup.db"` first).

Before launch, the Terms and Privacy pages need legal review. They are marked "Draft — legal review pending".
