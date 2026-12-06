"""End to end through the web app with the REAL engine (no fakes).

* An endpoint scan of a local ``openssl s_server`` (OpenSSL >= 3.5, hybrid X25519MLKEM768
  preferred) submitted through ``POST /scan`` with ``PQCHECKUP_ALLOW_PRIVATE_TARGETS=1``.
* A crafted zip bomb through ``POST /code`` with B's real ``open_zip``: the job fails with
  "Archive rejected" and the upload temp dir is gone.
* A small real code scan through ``POST /code``: done, no snippets stored.

Run with ``pytest -m "integration and not network" tests/web``. The conftest stand-ins
(renderers, ``open_zip``, DNS) are disabled for ``integration`` tests.
"""

from __future__ import annotations

import dataclasses
import html
import io
import json
import re
import subprocess
import threading
import time
import warnings
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from pqcheckup.web.app import create_app
from pqcheckup.web.config import Settings
from tests.helpers.pki import make_ca, make_cert

with warnings.catch_warnings():
    warnings.filterwarnings("ignore", message="Using `httpx`")
    from starlette.testclient import TestClient

pytestmark = pytest.mark.integration

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    for name in ("PQCHECKUP_ENV", "PQCHECKUP_TRUST_PROXY", "PQCHECKUP_PUBLIC_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PQCHECKUP_ALLOW_PRIVATE_TARGETS", "1")
    monkeypatch.setenv("PQCHECKUP_SYNC_JOBS", "1")
    monkeypatch.setenv("PQCHECKUP_DB_PATH", str(tmp_path / "e2e.db"))
    monkeypatch.setenv("PQCHECKUP_TMP_DIR", str(tmp_path / "tmp"))
    monkeypatch.setenv("PQCHECKUP_SECRET_KEY", "e2e-secret-" + "k" * 40)
    return dataclasses.replace(Settings.from_env(), cleanup_interval_s=0)


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings), follow_redirects=False) as c:  # real EngineScanner
        yield c


def _csrf(client: TestClient) -> str:
    match = CSRF_RE.search(client.get("/").text)
    assert match
    return html.unescape(match.group(1))


def _upload_dirs(settings: Settings) -> list[str]:
    root = Path(settings.tmp_dir)
    return sorted(p.name for p in root.glob("pqcheckup-up-*")) if root.exists() else []


@contextmanager
def s_server(openssl_bin: str, port: int, workdir: Path, *args: str) -> Iterator[None]:
    now = datetime.now(UTC)
    validity = {"not_before": now - timedelta(days=1), "not_after": now + timedelta(days=30)}
    ca = make_ca(cn="Post-Quantum Checkup e2e CA", **validity)
    cert_pem, key_pem = make_cert(ca, "localhost", san=["localhost"], **validity)
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "cert.pem").write_bytes(cert_pem)
    (workdir / "key.pem").write_bytes(key_pem)
    cmd = [
        openssl_bin,
        "s_server",
        "-accept",
        f"127.0.0.1:{port}",
        "-cert",
        str(workdir / "cert.pem"),
        "-key",
        str(workdir / "key.pem"),
        "-www",
        *args,
    ]
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    lines: list[str] = []
    ready = threading.Event()

    def drain() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line)
            if line.startswith("ACCEPT"):
                ready.set()
        ready.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        ready.wait(10)
        assert proc.poll() is None, "s_server exited: " + "".join(lines[-20:])
        yield
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        reader.join(timeout=5)


@pytest.mark.openssl
def test_endpoint_scan_against_local_hybrid_server(
    openssl_bin: str, free_port: int, tmp_path: Path, client: TestClient
) -> None:
    with s_server(
        openssl_bin, free_port, tmp_path / "srv", "-tls1_3", "-groups", "X25519MLKEM768:X25519"
    ):
        response = client.post(
            "/scan",
            data={"csrf_token": _csrf(client), "domain": f"localhost:{free_port}", "port": "443"},
        )
        assert response.status_code == 303, response.text[:500]
        location = response.headers["location"]
        assert re.fullmatch(r"/r/[A-Za-z0-9_-]{22}", location)

    status = client.get(f"/api{location}/status").json()
    assert status["state"] == "done", status
    page = client.get(location)
    assert page.status_code == 200
    # Hybrid key exchange preferred (base A), capped at C: the local CA is not trusted.
    assert status["grade"] == "C"
    assert 'class="grade-badge grade-c"' in page.text

    raw = json.loads(client.app.state.ctx.db.get_scan(location[3:]).raw_json)  # type: ignore[attr-defined]
    assert raw["host"] == "localhost" and raw["port"] == free_port
    assert raw["tls"]["kex_status"] == "pq_default"

    report = json.loads(client.get(f"{location}/report.json").text)
    assert report["summary"]["overall_grade"] == "C"
    assert report["code"] is None
    cbom = json.loads(client.get(f"{location}/cbom.json").text)
    assert cbom["bomFormat"] == "CycloneDX"
    assert client.get(f"{location}/report.html").status_code == 200

    # The 1-hour cache: a repeat (with another situation) makes no network scan.
    again = client.post(
        "/scan",
        data={
            "csrf_token": _csrf(client),
            "domain": f"localhost:{free_port}",
            "port": "443",
            "situation": "pci",
        },
    )
    assert again.status_code == 303 and again.headers["location"] != location
    assert client.get(f"/api{again.headers['location']}/status").json()["grade"] == "C"


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_zip_bomb_rejected_by_real_open_zip(client: TestClient, settings: Settings) -> None:
    bomb = _zip({"src/zeros.bin": b"\0" * (4 * 1024 * 1024), "src/app.py": b"print(1)\n"})
    assert len(bomb) < 64 * 1024
    response = client.post(
        "/code",
        data={"csrf_token": _csrf(client)},
        files={"archive": ("bomb.zip", bomb, "application/zip")},
    )
    assert response.status_code == 303
    location = response.headers["location"]
    page = client.get(location).text
    assert "Archive rejected" in page
    assert "compression ratio" in page
    assert client.get(f"/api{location}/status").json()["state"] == "error"
    assert _upload_dirs(settings) == []


def test_real_code_scan_stores_no_snippets(client: TestClient, settings: Settings) -> None:
    archive = _zip(
        {
            "app/keys.py": (
                b"from cryptography.hazmat.primitives.asymmetric import rsa\n"
                b"key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            ),
            "requirements.txt": b"cryptography==42.0.0\n",
        }
    )
    response = client.post(
        "/code",
        data={"csrf_token": _csrf(client)},
        files={"archive": ("demo.zip", archive, "application/zip")},
    )
    assert response.status_code == 303
    location = response.headers["location"]
    deadline = time.monotonic() + 30
    status = client.get(f"/api{location}/status").json()
    while status["state"] not in ("done", "error") and time.monotonic() < deadline:
        time.sleep(0.1)
        status = client.get(f"/api{location}/status").json()
    assert status["state"] == "done", client.get(location).text[-2000:]
    assert status["grade"] in {"A", "B", "C", "D", "F"}
    row = client.app.state.ctx.db.get_scan(location[3:])  # type: ignore[attr-defined]
    report = json.loads(row.report_json)
    assert report["code"]["stats"]["files_scanned"] >= 1
    assert report["code"]["findings"], "expected at least one finding for RSA keygen"
    assert all(f["snippet"] is None for f in report["code"]["findings"])
    assert all(f["snippet"] is None for f in report["findings"])
    assert "generate_private_key" not in (row.report_json or "")
    sarif = json.loads(client.get(f"{location}/results.sarif").text)
    assert sarif["version"] == "2.1.0"
    assert _upload_dirs(settings) == []
