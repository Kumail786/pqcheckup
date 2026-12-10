# MCP server (use it from an AI agent)

Post-Quantum Checkup ships an [MCP](https://modelcontextprotocol.io) server, so an AI agent
(Claude Code, Claude Desktop, Cursor, or any MCP client) can check post-quantum readiness itself.
It is a thin layer over the same engine the CLI and web app use, so results never drift.

## Install

```sh
pipx install 'pqcheckup[mcp]'
# or, in a virtualenv:
pip install 'pqcheckup[mcp]'
```

This adds the `pqcheckup-mcp` command. It speaks MCP over stdio. `pqcheckup mcp` starts the same
server, so it also runs without installing anything first:

```sh
uvx --with 'mcp>=2' pqcheckup mcp
```

The server is listed in the [Official MCP Registry](https://registry.modelcontextprotocol.io) as
`io.github.Kumail786/pqcheckup`.

## Point a client at it

Claude Code / Claude Desktop (`claude_desktop_config.json`, or `.mcp.json` in a project):

```json
{
  "mcpServers": {
    "pqcheckup": {
      "command": "pqcheckup-mcp"
    }
  }
}
```

For Claude Code you can also run:

```sh
claude mcp add pqcheckup -- pqcheckup-mcp
```

## Tools

| Tool | Arguments | What it does |
|---|---|---|
| `check_website` | `domain`, `port` (443), `include_ssh` (false), `allow_private` (false) | Checks a site's TLS (and, opt-in, its SSH) for post-quantum key exchange. |
| `check_connections` | `domain`, `max_origins` (12), `allow_private` (false) | Checks the site **and** the external origins its home page loads (CDNs, fonts, analytics, APIs), grading each and flagging the weakest link. |
| `check_code` | `path` | Scans a local directory or `.zip` for quantum-vulnerable cryptography (read in place, never executed). |

`check_website` and `check_code` each return a compact object: the **A–F grade**, a plain-language
**headline**, the compliance **deadlines** that apply, and the full report as **Markdown**.
`check_connections` returns the primary site's grade, each referenced origin's grade, the weakest
link, and which origins are not post-quantum.

```jsonc
// check_website("cloudflare.com")
{
  "target": "cloudflare.com",
  "grade": "B",
  "headline": "Overall grade B. 1 of 1 endpoint uses post-quantum key exchange by default.",
  "deadlines": [{"title": "EU PQC roadmap: start the transition", "date": "2026-12-31", "days_remaining": 24}],
  "report_markdown": "# Post-Quantum Checkup …",
  "hosted_checker": "https://pqcheckup.com"
}
```

```jsonc
// check_connections("example.com")
{
  "target": "example.com",
  "weakest_grade": "F",
  "summary": "example.com grades A, but 2 of 9 external origins it loads are not post-quantum (weakest link: F).",
  "primary": {"host": "example.com", "grade": "A", "post_quantum": true, "third_party": false},
  "third_parties": [
    {"host": "fonts.googleapis.com", "source": "style", "grade": "A", "post_quantum": true, "third_party": true},
    {"host": "ads.tracker.net", "source": "script", "grade": "F", "post_quantum": false, "third_party": true}
  ],
  "not_post_quantum": ["ads.tracker.net"]
}
```

`check_connections` reads the origins the HTML **declares** (scripts, styles, fonts, images, frames,
media, preconnect and preload hints, form targets) and follows up to two same-site redirects; it does
not run JavaScript, so purely dynamic `fetch()` calls are out of scope. Origins named only in a
`dns-prefetch` hint are left out: the hint opens no connection, so there is nothing to grade.

## Safety

- `check_website` and `check_connections` scan **public hosts only** by default (the engine's SSRF
  guard with IP pinning), so an agent cannot be steered into probing internal or cloud-metadata
  addresses. `check_connections` also caps how many origins it will follow. Pass
  `allow_private: true` only to check a host on your own network.
- Only check hosts you own or are authorized to test. SSH is opt-in (`include_ssh`).
- `check_code` reads files in place and never runs them.
