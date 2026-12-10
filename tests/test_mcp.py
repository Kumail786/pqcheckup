"""The MCP tool logic (no ``mcp`` package needed) and a guarded server-build smoke test."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pqcheckup.mcp import tools
from pqcheckup.models import IpPolicy


def _fake_report() -> Any:
    return SimpleNamespace(
        summary=SimpleNamespace(
            overall_grade=SimpleNamespace(value="B"),
            headline="Post-quantum supported, with a gap to close.",
        ),
        deadlines=[
            SimpleNamespace(
                title="EU PQC roadmap",
                framework="EU",
                date="2026-12-31",
                days_remaining=24,
                verification="primary",
            ),
            # Secondary / past deadlines must be filtered out of the compact summary.
            SimpleNamespace(
                title="Reported only",
                framework="X",
                date="2027-01-01",
                days_remaining=25,
                verification="secondary",
            ),
            SimpleNamespace(
                title="Already passed",
                framework="Y",
                date="2020-01-01",
                days_remaining=-5,
                verification="primary",
            ),
        ],
    )


@pytest.fixture
def patched(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    captured: dict[str, Any] = {}

    def fake_scan(
        domains: Any = (), *, options: Any = None, code_path: Any = None, **_: Any
    ) -> Any:
        captured["domains"] = list(domains)
        captured["options"] = options
        captured["code_path"] = code_path
        return _fake_report()

    monkeypatch.setattr(tools.api, "scan", fake_scan)
    monkeypatch.setattr(tools.api, "render", lambda report, fmt: f"# report ({fmt})")
    return captured


def test_check_website_shapes_output(patched: dict[str, Any]) -> None:
    out = tools.check_website("example.com")
    assert out["target"] == "example.com"
    assert out["grade"] == "B"
    assert out["headline"].startswith("Post-quantum supported")
    assert out["report_markdown"] == "# report (md)"
    assert out["hosted_checker"] == "https://pqcheckup.com"
    # Only the upcoming, primary deadline survives.
    assert [d["title"] for d in out["deadlines"]] == ["EU PQC roadmap"]


def test_check_website_defaults_to_public_only(patched: dict[str, Any]) -> None:
    tools.check_website("example.com", port=8443, include_ssh=True)
    opts = patched["options"]
    assert opts.ip_policy == IpPolicy.PUBLIC_ONLY  # agent can't be steered to internal hosts
    assert opts.tls_port == 8443
    assert opts.ssh is True
    assert patched["domains"] == ["example.com"]


def test_check_website_allow_private_opt_in(patched: dict[str, Any]) -> None:
    tools.check_website("intranet.local", allow_private=True)
    assert patched["options"].ip_policy == IpPolicy.ANY


def test_check_website_rejects_empty_domain() -> None:
    with pytest.raises(ValueError, match="domain is required"):
        tools.check_website("   ")


def _fake_graph() -> Any:
    node = lambda host, grade, pq, tp, src, up=True: SimpleNamespace(  # noqa: E731
        host=host, port=443, source=src, third_party=tp, grade=grade, post_quantum=pq, reachable=up
    )
    primary = node("example.com", "A", True, False, "page")
    origins = [
        node("fonts.googleapis.com", "A", True, True, "style"),
        node("ads.tracker.net", "F", False, True, "script"),
    ]
    return SimpleNamespace(
        primary=primary,
        origins=origins,
        weakest_grade="F",
        not_pq=[origins[1]],
    )


def test_check_connections_shapes_output(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_graph(domain: str, *, options: Any = None, max_origins: int = 12) -> Any:
        captured["domain"] = domain
        captured["options"] = options
        captured["max_origins"] = max_origins
        return _fake_graph()

    monkeypatch.setattr(tools.api, "scan_connection_graph", fake_graph)
    out = tools.check_connections("example.com", max_origins=5)

    assert captured["domain"] == "example.com" and captured["max_origins"] == 5
    assert captured["options"].ip_policy == IpPolicy.PUBLIC_ONLY  # safe default
    assert out["weakest_grade"] == "F"
    assert out["primary"]["grade"] == "A"
    assert [o["host"] for o in out["third_parties"]] == ["fonts.googleapis.com", "ads.tracker.net"]
    assert out["not_post_quantum"] == ["ads.tracker.net"]
    assert "not post-quantum" in out["summary"]


def test_check_connections_allow_private_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        tools.api,
        "scan_connection_graph",
        lambda domain, *, options=None, max_origins=12: (
            captured.update(options=options) or _fake_graph()
        ),
    )
    tools.check_connections("intranet.local", allow_private=True)
    assert captured["options"].ip_policy == IpPolicy.ANY


def test_check_connections_rejects_empty_domain() -> None:
    with pytest.raises(ValueError, match="domain is required"):
        tools.check_connections("")


def test_check_code_shapes_output(patched: dict[str, Any]) -> None:
    out = tools.check_code("/repo")
    assert out["path"] == "/repo"
    assert out["grade"] == "B"
    assert patched["code_path"] == "/repo"
    assert out["report_markdown"] == "# report (md)"


def test_check_code_rejects_empty_path() -> None:
    with pytest.raises(ValueError, match="path is required"):
        tools.check_code("")


def test_server_builds_when_mcp_installed() -> None:
    pytest.importorskip("mcp")  # the extra is optional; skip where it isn't installed
    from pqcheckup.mcp.server import build_server

    server = build_server()
    assert server is not None


def test_tool_definitions_describe_every_parameter_and_hint_read_only() -> None:
    pytest.importorskip("mcp")
    import asyncio

    from pqcheckup.mcp.server import build_server

    listed = asyncio.run(build_server().list_tools())
    assert {t.name for t in listed} == {"check_website", "check_connections", "check_code"}
    for tool in listed:
        data = tool.model_dump(by_alias=True, exclude_none=True)
        assert data["title"] and len(data["description"]) > 200
        for name, prop in data["inputSchema"]["properties"].items():
            assert prop.get("description"), f"{tool.name}.{name} has no description"
        assert data["annotations"]["readOnlyHint"] is True
        assert data["annotations"]["destructiveHint"] is False
        assert data["outputSchema"]["properties"], f"{tool.name} has no output schema"
