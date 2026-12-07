"""Model Context Protocol server for Post-Quantum Checkup.

Exposes the scanner to AI agents (Claude, Cursor, any MCP client) as tools. The tool logic lives
in :mod:`pqcheckup.mcp.tools` as plain functions (no MCP SDK needed to import or test them); the
thin binding to the ``mcp`` package is in :mod:`pqcheckup.mcp.server`.
"""

from __future__ import annotations

from pqcheckup.mcp.tools import check_code, check_connections, check_website

__all__ = ["check_code", "check_connections", "check_website"]
