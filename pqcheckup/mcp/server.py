"""MCP server entry point: binds the tool functions to the ``mcp`` package and runs over stdio.

Run it as ``pqcheckup-mcp`` (installed by the ``mcp`` extra). Point an MCP client at that command;
for Claude Code / Claude Desktop:

    {"mcpServers": {"pqcheckup": {"command": "pqcheckup-mcp"}}}

The ``mcp`` SDK is imported lazily so the rest of the package (and its tests) need no extra deps.
"""

from typing import Annotated, Any

from pqcheckup.constants import VERSION
from pqcheckup.mcp import tools

INSTRUCTIONS = (
    "Check whether websites, SSH servers and code are ready for post-quantum cryptography. "
    "Use check_website for a single domain, check_connections to also grade the external origins "
    "a page loads (CDNs, fonts, analytics, APIs) and find the weakest link, and check_code for a "
    "local repository. Each returns an A-F grade with plain-language detail. Only check hosts the "
    "user owns or is authorized to test."
)


DOMAIN = (
    'Host to check: a hostname, host:port or URL, for example "example.com", '
    '"example.com:8443" or "https://example.com/". Only the host and port are used.'
)
ALLOW_PRIVATE = (
    "Allow private, loopback, link-local and cloud-metadata addresses. Default false: such "
    "addresses are refused so the server cannot be used to probe internal networks. Set it only "
    "for a host on the user's own network that they are authorized to test."
)
CHECK_WEBSITE = """\
Grade one website's readiness for post-quantum cryptography, A to F, from live handshakes.

It reports whether the host negotiates hybrid post-quantum key exchange (X25519MLKEM768) when a \
browser-like client offers it, which TLS versions are enabled, and the certificate's health, then \
lists what to change and the compliance deadlines that apply. With include_ssh it also grades the \
SSH server's key exchange.

Use it for a single host. Use check_connections instead to also grade the third-party servers \
(CDNs, fonts, analytics, APIs) the site's home page loads, and check_code for source code.

Behavior: read-only and safe to repeat. It connects only to the host being checked (a few TLS \
handshakes, one HEAD / request and an HTTP/3 probe, plus one SSH handshake with include_ssh), \
sends nothing to any other service and stores nothing. It usually takes a few seconds, up to \
about 30 for a slow host. \
Private and internal addresses are refused unless allow_private is true. An empty, invalid or \
unresolvable domain returns an error. Only check hosts the user owns or is authorized to test.

Returns: target, grade (A-F), headline (one plain-language sentence), deadlines (title, \
framework, date, days_remaining), report_markdown (the full report with findings and fixes) and \
hosted_checker (a link to the free web version)."""
CHECK_CONNECTIONS = """\
Grade a website and every third-party server its home page makes the browser connect to, and \
name the weakest link.

A site can use post-quantum key exchange on its own domain while still loading scripts, fonts, \
frames or APIs from servers that do not. This fetches the home page once over HTTPS, finds the \
origins it references (scripts, styles, fonts, images, frames, preconnect and preload hints, form \
targets) without running JavaScript, then grades each one with the same TLS check as \
check_website.

Use it when the question is whether visitors' connections are post-quantum end to end. Use \
check_website for one host's full report (TLS versions, certificate, SSH), and check_code for \
source code.

Behavior: read-only and safe to repeat. It connects to the site and to each origin it grades; \
nothing is sent to any other service and nothing is stored. It takes longer than check_website, \
usually under a minute with the default 12 origins. Origins loaded only by JavaScript or after \
sign-in are not seen, so the list is a minimum. Private and internal addresses are refused unless \
allow_private is true. Only check sites the user owns or is authorized to test.

Returns: target, summary (one sentence), weakest_grade, primary and third_parties (each with \
host, port, source, third_party, grade, post_quantum, reachable), not_post_quantum (hosts that \
fall back to classical key exchange) and hosted_checker."""
CHECK_CODE = """\
Scan a local directory or .zip file for cryptography that a quantum computer will break, and \
grade it A to F.

It looks for RSA, elliptic-curve and finite-field Diffie-Hellman use, plus broken ciphers and \
legacy TLS settings, in source code (Python, JavaScript/TypeScript, Java/Kotlin, Go, C#, PHP, \
Ruby, Rust, C/C++ and Swift), configs (nginx, Apache, HAProxy, OpenSSH, openssl.cnf, \
Terraform), dependency manifests and committed keys, and says what to change.

Use it for code on the machine running this server. Use check_website or check_connections for \
live sites.

Behavior: read-only. Files are read in place and never executed or modified; nothing leaves the \
machine. Large repositories can take a minute. A path that does not exist, or is neither a \
directory nor a .zip, returns an error.

Returns: path, grade (A-F), headline, deadlines (title, framework, date, days_remaining), \
report_markdown (the top findings with file and line, and the fixes) and hosted_checker."""


def build_server() -> Any:
    """Build the MCP server with its three tools registered. Needs the ``mcp`` package (>=2)."""
    try:
        from mcp.server.mcpserver import MCPServer
    except ModuleNotFoundError as exc:  # pragma: no cover - exercised only without the extra
        raise SystemExit(
            "The MCP server needs the 'mcp' package (>=2). Install it with:\n"
            "  pipx install 'pqcheckup[mcp]'\n"
            "or run it without installing:  uvx --with 'mcp>=2' pqcheckup mcp\n"
            "or, in a virtualenv:  pip install 'pqcheckup[mcp]'"
        ) from exc

    from mcp.types import ToolAnnotations
    from pydantic import Field

    server = MCPServer("pqcheckup", version=VERSION, instructions=INSTRUCTIONS)
    network_read_only = ToolAnnotations(
        read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True
    )

    @server.tool(
        title="Check a website's post-quantum readiness",
        description=CHECK_WEBSITE,
        annotations=network_read_only,
    )
    def check_website(
        domain: Annotated[str, Field(description=DOMAIN, min_length=1)],
        port: Annotated[
            int,
            Field(
                description="TLS port, used when the domain does not name one. Default 443.",
                ge=1,
                le=65535,
            ),
        ] = 443,
        include_ssh: Annotated[
            bool,
            Field(
                description=(
                    "Also grade the SSH server on port 22 of the same host (its key exchange: "
                    "mlkem768x25519-sha256 or sntrup761x25519-sha512). Default false."
                )
            ),
        ] = False,
        allow_private: Annotated[bool, Field(description=ALLOW_PRIVATE)] = False,
    ) -> tools.WebsiteResult:
        return tools.check_website(
            domain, port=port, include_ssh=include_ssh, allow_private=allow_private
        )

    @server.tool(
        title="Check a website and the servers its page loads",
        description=CHECK_CONNECTIONS,
        annotations=network_read_only,
    )
    def check_connections(
        domain: Annotated[str, Field(description=DOMAIN, min_length=1)],
        max_origins: Annotated[
            int,
            Field(
                description=(
                    "Most third-party origins to grade, in the order the page references them. "
                    "Default 12; 0 grades only the site itself."
                ),
                ge=0,
                le=30,
            ),
        ] = 12,
        allow_private: Annotated[bool, Field(description=ALLOW_PRIVATE)] = False,
    ) -> tools.ConnectionsResult:
        return tools.check_connections(domain, max_origins=max_origins, allow_private=allow_private)

    @server.tool(
        title="Scan local code for quantum-vulnerable cryptography",
        description=CHECK_CODE,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
    )
    def check_code(
        path: Annotated[
            str,
            Field(
                description=(
                    "Absolute path to a directory or a .zip file on the machine running this "
                    'server, for example "/home/me/project" or "/tmp/project.zip".'
                ),
                min_length=1,
            ),
        ],
    ) -> tools.CodeResult:
        return tools.check_code(path)

    return server


def main() -> None:
    """Console-script entry point: run the server over stdio."""
    build_server().run()


if __name__ == "__main__":
    main()
