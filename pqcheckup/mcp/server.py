"""MCP server entry point: binds the tool functions to the ``mcp`` package and runs over stdio.

Run it as ``pqcheckup-mcp`` (installed by the ``mcp`` extra). Point an MCP client at that command;
for Claude Code / Claude Desktop:

    {"mcpServers": {"pqcheckup": {"command": "pqcheckup-mcp"}}}

The ``mcp`` SDK is imported lazily so the rest of the package (and its tests) need no extra deps.
"""

from __future__ import annotations

from typing import Any

from pqcheckup.constants import VERSION
from pqcheckup.mcp import tools

INSTRUCTIONS = (
    "Check whether websites, SSH servers and code are ready for post-quantum cryptography. "
    "Use check_website for a single domain, check_connections to also grade the external origins "
    "a page loads (CDNs, fonts, analytics, APIs) and find the weakest link, and check_code for a "
    "local repository. Each returns an A-F grade with plain-language detail. Only check hosts the "
    "user owns or is authorized to test."
)


def build_server() -> Any:
    """Build the MCP server with the two tools registered. Requires the ``mcp`` package (>=2)."""
    try:
        from mcp.server.mcpserver import MCPServer
    except ModuleNotFoundError as exc:  # pragma: no cover - exercised only without the extra
        raise SystemExit(
            "The MCP server needs the 'mcp' package (>=2). Install it with:\n"
            "  pipx install 'pqcheckup[mcp]'\n"
            "or run it without installing:  uvx --with 'mcp>=2' pqcheckup mcp\n"
            "or, in a virtualenv:  pip install 'pqcheckup[mcp]'"
        ) from exc

    server = MCPServer("pqcheckup", version=VERSION, instructions=INSTRUCTIONS)

    @server.tool()
    def check_website(
        domain: str,
        port: int = 443,
        include_ssh: bool = False,
        allow_private: bool = False,
    ) -> dict[str, Any]:
        """Check whether a website is ready for post-quantum cryptography.

        Args:
            domain: Hostname, host:port, or URL (for example "example.com").
            port: TLS port if not given in the domain. Default 443.
            include_ssh: Also check the SSH server on port 22 (owner/authorized hosts only).
            allow_private: Permit private/internal addresses. Off by default for safety.

        Returns the A-F post-quantum readiness grade, a headline, the deadlines that apply, and the
        full report as Markdown.
        """
        return tools.check_website(
            domain, port=port, include_ssh=include_ssh, allow_private=allow_private
        )

    @server.tool()
    def check_connections(
        domain: str,
        max_origins: int = 12,
        allow_private: bool = False,
    ) -> dict[str, Any]:
        """Check a site and the external origins its home page loads; grade the weakest link.

        A site can be post-quantum on its own domain yet still pull in scripts, fonts, frames or
        APIs from other origins that are not. This fetches the page, finds those origins and grades
        each one.

        Args:
            domain: Hostname, host:port, or URL (for example "example.com").
            max_origins: Most external origins to grade. Default 12.
            allow_private: Permit private/internal addresses. Off by default for safety.

        Returns the primary site's grade, each referenced origin's grade, the weakest link, and the
        origins that are not post-quantum.
        """
        return tools.check_connections(domain, max_origins=max_origins, allow_private=allow_private)

    @server.tool()
    def check_code(path: str) -> dict[str, Any]:
        """Scan a local directory or .zip for quantum-vulnerable cryptography.

        Args:
            path: A directory or a .zip file on this machine.

        Covers source, configs, dependencies and committed keys. The code is read in place and
        never executed. Returns the grade, headline, deadlines and full Markdown report.
        """
        return tools.check_code(path)

    return server


def main() -> None:
    """Console-script entry point: run the server over stdio."""
    build_server().run()


if __name__ == "__main__":
    main()
