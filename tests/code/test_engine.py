"""scan_code orchestration: snippets, deadline, progress, stats (IMPLEMENTATION_PLAN.md §6.1)."""

from __future__ import annotations

from pathlib import Path

from pqcheckup.code.engine import scan_code
from pqcheckup.code.sources import open_directory
from pqcheckup.models import CodeScanResult, Context, ScanOptions

RSA = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "k = rsa.generate_private_key(65537, 2048)\n"
)


def _write(root: Path, files: dict[str, str | bytes]) -> Path:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode() if isinstance(data, str) else data)
    return root


def _scan(root: Path, **kw: object) -> CodeScanResult:
    with open_directory(root) as source:
        return scan_code(source, ScanOptions(**kw))  # type: ignore[arg-type]


def test_snippets_follow_the_option(tmp_path: Path) -> None:
    _write(tmp_path, {"a.py": RSA})
    [with_snip] = _scan(tmp_path).findings
    [without] = _scan(tmp_path, include_snippets=False).findings
    assert with_snip.snippet and "generate_private_key" in with_snip.snippet
    assert without.snippet is None
    assert with_snip.id == without.id


def test_deadline_truncates(tmp_path: Path) -> None:
    _write(tmp_path, {f"m{i}.py": RSA for i in range(5)})
    result = _scan(tmp_path, code_deadline_s=0.0)
    assert result.stats.truncated is True
    assert "time budget" in " ".join(result.errors)


def test_stats_and_skip_reasons(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "app.py": RSA,
            "plain.py": "x = 1\n",
            "README.md": "rsa.generate_private_key(65537, 1024)\n",
            "blob.dat": b"\x00\x01" * 100,
            "tests/test_app.py": RSA,
        },
    )
    result = _scan(tmp_path)
    stats = result.stats
    assert stats.files_seen == 5
    assert stats.languages["python"] == 2  # files actually scanned
    assert stats.files_skipped["no_keyword"] == 1
    assert stats.files_skipped["prose"] == 1
    by_path = {f.location.path: f for f in result.findings}
    assert set(by_path) == {"app.py", "tests/test_app.py"}
    assert by_path["tests/test_app.py"].context == Context.TEST


def test_progress_callback(tmp_path: Path) -> None:
    _write(tmp_path, {"a.py": RSA})
    seen: list[str] = []
    with open_directory(tmp_path) as source:
        scan_code(source, ScanOptions(), progress=seen.append)
    assert seen and seen[-1].startswith("code: done")


def test_findings_are_sorted_and_unique(tmp_path: Path) -> None:
    _write(tmp_path, {"b.py": RSA + RSA, "a.py": RSA})
    findings = _scan(tmp_path).findings
    keys = [(f.location.path, f.location.line, f.rule_id) for f in findings]
    assert keys == sorted(keys) and len(keys) == len(set(keys))
    assert len({f.id for f in findings}) == len(findings)
