"""Web test fixtures (IMPLEMENTATION_PLAN.md §9, web row).

* ``FakeScanner``: a ``ScannerPort`` returning golden data (``tests/data/golden``) and building a
  small but contract-valid ``Report`` itself, so web tests never depend on A/B/C being finished.
* ``renderers``/``zip_reader`` (autouse, skipped for ``integration`` tests): when
  ``pqcheckup.report.render_html``/``render`` or ``pqcheckup.code.sources.open_zip`` still raise
  (stubs), they are replaced with simple stand-ins. Once the real ones work they are used.
* ``fake_dns`` (autouse, skipped for ``integration``): ``socket.getaddrinfo`` answers from a table,
  so no test touches real DNS. Unknown names resolve to a public address.
* ``web``: an app + ``TestClient`` (lifespan running, ``PQCHECKUP_SYNC_JOBS`` on) with helpers.
"""

from __future__ import annotations

import dataclasses
import html
import io
import json
import re
import socket
import tomllib
import warnings
import zipfile
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from pqcheckup import report as report_mod
from pqcheckup import serialization
from pqcheckup.code import sources as code_sources
from pqcheckup.code.sources import CodeSource, SourceFile, ZipLimits
from pqcheckup.constants import VERSION
from pqcheckup.errors import ArchiveRejected
from pqcheckup.models import (
    CodeScanResult,
    DeadlineView,
    EndpointResult,
    Grade,
    GradeResult,
    ProgressFn,
    RemediationView,
    Report,
    ScanOptions,
    Summary,
    TargetSpec,
    ToolInfo,
    TopAction,
    utc_timestamp,
)
from pqcheckup.web.app import create_app
from pqcheckup.web.config import Settings
from pqcheckup.web.context import AppContext
from tests.conftest import GOLDEN_DIR, load_golden

with warnings.catch_warnings():
    warnings.filterwarnings("ignore", message="Using `httpx` with `starlette.testclient`")
    from starlette.testclient import TestClient

PUBLIC_IP = "93.184.215.14"
TEST_SECRET = "test-secret-" + "x" * 40
CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
RESULT_RE = re.compile(r"^/([rc])/([A-Za-z0-9_-]{22})$")

with (GOLDEN_DIR / "EXPECTED.toml").open("rb") as _fh:
    EXPECTED: dict[str, dict[str, Any]] = tomllib.load(_fh)


# --------------------------------------------------------------------------- fake report
def fake_report(
    endpoints: list[EndpointResult],
    code: CodeScanResult | None,
    options: ScanOptions,
    *,
    scan_id: str,
    grade: str,
) -> Report:
    domain_grades = {
        f"{ep.host}:{ep.port}": GradeResult(
            grade=Grade(grade), base=Grade(grade), reasons=[f"Fake reason for {ep.host}."]
        )
        for ep in endpoints
    }
    code_grade = None
    if code is not None:
        code_grade = GradeResult(grade=Grade(grade), reasons=["Fake code reason."])
    findings = list(code.findings) if code is not None else []
    target = endpoints[0].host if endpoints else (code.root_label if code else "nothing")
    return Report(
        report_schema_version="1.0",
        tool=ToolInfo("pqcheckup", VERSION, "2026-12-06"),
        scan_id=scan_id,
        generated_at="2026-12-06T12:00:00Z",
        options=options,
        summary=Summary(
            overall_grade=Grade(grade),
            headline=f"Fake headline for {target}.",
            top_actions=[TopAction("nginx.hybrid", "Turn on hybrid key exchange in nginx", 1, 75)],
            domain_grades=domain_grades,
            code_grade=code_grade,
            counts={"high": 1},
        ),
        endpoints=list(endpoints),
        code=code,
        findings=findings,
        deadlines=[
            DeadlineView(
                id="sama-inventory",
                framework="sama",
                jurisdiction="Saudi Arabia",
                title="SAMA: cryptographic inventory procedures",
                date="2026-12-31",
                date_text="",
                days_remaining=25,
                requirement="Identify and classify all crypto assets.",
                applies_to="SAMA-licensed firms",
                verification="secondary",
                label="reported",
            )
        ],
        remediations=[
            RemediationView(
                id="nginx.hybrid",
                title="Turn on hybrid post-quantum key exchange in nginx",
                platforms=["nginx"],
                verification="V",
                effort="config",
                steps=["Upgrade to OpenSSL 3.5."],
                reviewed="2026-12-06",
            )
        ],
        methodology={"rubric_version": "1"},
    )


@dataclass
class FakeScanner:
    """Golden-data ``ScannerPort`` that records every call."""

    endpoint_golden: str = "endpoint_pq_default_legacy"
    code_golden: str = "code_result_mixed"
    endpoint_error: BaseException | None = None
    delay_s: float = 0.0
    graph_error: BaseException | None = None
    endpoint_calls: list[tuple[TargetSpec, ScanOptions]] = field(default_factory=list)
    code_calls: list[tuple[str, list[str], ScanOptions]] = field(default_factory=list)
    report_calls: list[ScanOptions] = field(default_factory=list)
    graph_calls: list[tuple[str, ScanOptions, int]] = field(default_factory=list)

    def scan_endpoint(
        self, spec: TargetSpec, options: ScanOptions, progress: ProgressFn | None
    ) -> EndpointResult:
        self.endpoint_calls.append((spec, options))
        if progress is not None:
            progress("Checking TLS 1.3 support")
        if self.delay_s:
            import time

            time.sleep(self.delay_s)
        if self.endpoint_error is not None:
            raise self.endpoint_error
        golden = load_golden(self.endpoint_golden)
        assert isinstance(golden, EndpointResult)
        # Like the real scanner: the handshakes are stamped with the time they ran.
        return dataclasses.replace(
            golden, host=spec.host, port=spec.port, scanned_at=utc_timestamp()
        )

    def scan_code(
        self, source: CodeSource, options: ScanOptions, progress: ProgressFn | None
    ) -> CodeScanResult:
        names = [f.rel_path for f in source.iter_files()]
        self.code_calls.append((source.label, names, options))
        golden = load_golden(self.code_golden)
        assert isinstance(golden, CodeScanResult)
        golden.root_label = source.label
        for finding in golden.findings:
            finding.snippet = "SECRET-SNIPPET-THAT-MUST-NOT-BE-STORED"
        return golden

    def build_report(
        self,
        endpoints: Any,
        code: CodeScanResult | None,
        options: ScanOptions,
        *,
        scan_id: str,
    ) -> Report:
        self.report_calls.append(options)
        eps = list(endpoints)
        golden = self.endpoint_golden if eps else self.code_golden
        expected = EXPECTED[golden]
        grade = str(expected.get("grade") or expected.get("code_grade"))
        return fake_report(eps, code, options, scan_id=scan_id, grade=grade)

    def connection_graph(self, target: str, options: ScanOptions, *, max_origins: int) -> Any:
        from pqcheckup.net.graph import ConnectionGraph, GraphNode

        self.graph_calls.append((target, options, max_origins))
        if self.graph_error is not None:
            raise self.graph_error
        host = target.split(":")[0]
        primary = GraphNode(host, 443, "page", False, True, True, "A")
        origins = [
            GraphNode("fonts.googleapis.com", 443, "style", True, True, True, "A"),
            GraphNode("ads.tracker.net", 443, "script", True, True, False, "F"),
        ][:max_origins]
        weakest = "F" if any(o.grade == "F" for o in origins) else "A"
        return ConnectionGraph(primary=primary, origins=origins, weakest_grade=weakest)


# --------------------------------------------------------------------------- stand-ins
def fake_render_html(report: Report, *, standalone: bool = True, audience: str = "cli") -> str:
    items = "".join(
        f"<li>{html.escape(f.rule_id)} {html.escape(f.location.path if f.location else '')}</li>"
        for f in report.findings
    )
    body = (
        f'<section id="summary"><p class="fake-report">Overall grade '
        f"{html.escape(report.summary.overall_grade.value)}</p><ul>{items}</ul></section>"
        '<section id="actions"><h2>Fix these first</h2></section>'
    )
    if standalone:
        return f"<!DOCTYPE html><html><head><style>p{{}}</style></head><body>{body}</body></html>"
    return body


def fake_render(report: Report, fmt: str, *, audience: str = "cli") -> str:
    if fmt == "html":
        return fake_render_html(report, standalone=True)
    if fmt == "json":
        return serialization.dumps(report)
    if fmt == "cbom":
        return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6"})
    if fmt == "sarif":
        return json.dumps({"version": "2.1.0", "runs": []})
    if fmt == "md":
        return f"# Post-Quantum Checkup\n\nGrade {report.summary.overall_grade.value}\n"
    raise ValueError(fmt)


class _ZipSource:
    def __init__(self, path: str, label: str) -> None:
        self.label = label
        self.skipped: list[str] = []
        try:
            self._zf = zipfile.ZipFile(path)
        except zipfile.BadZipFile as exc:
            raise ArchiveRejected("not a valid zip") from exc

    def iter_files(self) -> Iterator[SourceFile]:
        for info in self._zf.infolist():
            if not info.is_dir():
                yield SourceFile(
                    info.filename, info.file_size, lambda n=info.filename: self._zf.read(n)
                )

    def __enter__(self) -> _ZipSource:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._zf.close()


def fake_open_zip(
    path: Any, *, limits: ZipLimits = ZipLimits(), exclude: Any = (), label: str = "upload.zip"
) -> CodeSource:
    return _ZipSource(str(path), label)


def make_zip(files: Mapping[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in (files or {"app/crypto.py": b"from cryptography import x509\n"}).items():
            zf.writestr(name, data)
    return buf.getvalue()


def _sample_report() -> Report:
    ep = load_golden("endpoint_pq_default_legacy")
    assert isinstance(ep, EndpointResult)
    return fake_report([ep], None, ScanOptions(), scan_id="sample", grade="B")


@pytest.fixture(autouse=True)
def renderers(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Use C's renderers when they work; fall back to stand-ins while they are stubs."""
    if request.node.get_closest_marker("integration"):
        return
    sample = _sample_report()
    try:
        report_mod.render_html(sample, standalone=False)
    except Exception:
        monkeypatch.setattr(report_mod, "render_html", fake_render_html)
    try:
        for fmt in ("html", "json", "cbom", "sarif"):
            report_mod.render(sample, fmt)
    except Exception:
        monkeypatch.setattr(report_mod, "render", fake_render)


@pytest.fixture(autouse=True)
def zip_reader(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Use B's ``open_zip`` when it works; fall back to a zipfile stand-in while it is a stub."""
    if request.node.get_closest_marker("integration"):
        return
    probe = tmp_path / "probe.zip"
    probe.write_bytes(make_zip())
    try:
        with code_sources.open_zip(probe) as src:
            list(src.iter_files())
    except Exception:
        monkeypatch.setattr(code_sources, "open_zip", fake_open_zip)
    finally:
        probe.unlink()


@dataclass
class FakeDns:
    """``socket.getaddrinfo`` stand-in: ``answers[name] = [ips]``; ``missing`` names fail."""

    answers: dict[str, list[str]] = field(default_factory=dict)
    missing: set[str] = field(default_factory=set)
    queries: list[str] = field(default_factory=list)

    def __call__(self, host: Any, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        name = host.decode() if isinstance(host, bytes) else str(host)
        self.queries.append(name)
        if name in self.missing:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        out = []
        for ip in self.answers.get(name, [PUBLIC_IP]):
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, int(port or 0), 0, 0) if family == socket.AF_INET6 else (ip, port)
            out.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
        return out


@pytest.fixture(autouse=True)
def fake_dns(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> FakeDns | None:
    if request.node.get_closest_marker("integration"):
        return None
    dns = FakeDns()
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    return dns


# --------------------------------------------------------------------------- app + client
class Web:
    """A running app with a ``TestClient`` (no redirects followed) and form helpers."""

    def __init__(self, client: TestClient, scanner: FakeScanner) -> None:
        self.client = client
        self.scanner = scanner

    @property
    def ctx(self) -> AppContext:
        ctx = self.client.app.state.ctx  # type: ignore[attr-defined]
        assert isinstance(ctx, AppContext)
        return ctx

    def csrf(self) -> str:
        page = self.client.get("/")
        match = CSRF_RE.search(page.text)
        assert match, "no CSRF token on the landing page"
        return html.unescape(match.group(1))

    def post(self, path: str, data: Mapping[str, Any], *, csrf: bool = True, **kwargs: Any) -> Any:
        payload = dict(data)
        if csrf:
            payload.setdefault("csrf_token", self.csrf())
        return self.client.post(path, data=payload, **kwargs)

    def scan(
        self,
        domain: str = "example.org",
        *,
        headers: Mapping[str, str] | None = None,
        **fields: Any,
    ) -> Any:
        return self.post("/scan", {"domain": domain, "port": "443", **fields}, headers=headers)

    def scan_id(
        self,
        domain: str = "example.org",
        *,
        headers: Mapping[str, str] | None = None,
        **fields: Any,
    ) -> str:
        response = self.scan(domain, headers=headers, **fields)
        assert response.status_code == 303, response.text[:500]
        match = RESULT_RE.match(response.headers["location"])
        assert match, response.headers["location"]
        return match.group(2)

    def graph(
        self, domain: str = "example.org", *, csrf: bool = True, **kwargs: Any
    ) -> Any:
        return self.post("/graph", {"domain": domain}, csrf=csrf, **kwargs)

    def graph_id(self, domain: str = "example.org", **kwargs: Any) -> str:
        response = self.graph(domain, **kwargs)
        assert response.status_code == 303, response.text[:500]
        return response.headers["location"].rsplit("/", 1)[-1]

    def upload_dirs(self) -> list[str]:
        root = Path(self.ctx.settings.tmp_dir)
        return sorted(p.name for p in root.glob("pqcheckup-up-*")) if root.exists() else []

    def upload(
        self, content: bytes, filename: str = "project.zip", *, csrf: bool = True, **kwargs: Any
    ) -> Any:
        data = {"csrf_token": self.csrf()} if csrf else {}
        return self.client.post(
            "/code",
            data=data,
            files={"archive": (filename, content, "application/zip")},
            **kwargs,
        )


@pytest.fixture
def scanner() -> FakeScanner:
    return FakeScanner()


@pytest.fixture
def base_settings(tmp_path: Path) -> Settings:
    """Dev settings with generous limits; rate-limit tests tighten them."""
    return Settings(
        secret_key=TEST_SECRET,
        db_path=str(tmp_path / "web.db"),
        tmp_dir=str(tmp_path / "tmp"),
        sync_jobs=True,
        cleanup_interval_s=0,
        rate_scan_hour=1000,
        rate_scan_day=1000,
        rate_target_day=1000,
        rate_upload_hour=1000,
        rate_form_hour=1000,
        geo_enabled=False,
    )


@pytest.fixture
def make_web(base_settings: Settings, scanner: FakeScanner) -> Iterator[Callable[..., Web]]:
    clients: list[TestClient] = []

    def factory(*, base_url: str = "http://testserver", **overrides: Any) -> Web:
        settings = dataclasses.replace(base_settings, **overrides)
        client = TestClient(
            create_app(settings, scanner=scanner), base_url=base_url, follow_redirects=False
        )
        client.__enter__()
        clients.append(client)
        return Web(client, scanner)

    yield factory
    for client in clients:
        client.__exit__(None, None, None)


@pytest.fixture
def web(make_web: Callable[..., Web]) -> Web:
    return make_web()
