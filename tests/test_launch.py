"""pqcheckup-web / pqcheckup-admin explain a missing ``web`` extra instead of crashing."""

from __future__ import annotations

import sys

import pytest

from pqcheckup.web import launch


@pytest.mark.parametrize(
    ("entry", "prog"), [(launch.web, "pqcheckup-web"), (launch.admin, "pqcheckup-admin")]
)
def test_missing_web_extra_is_explained(
    entry, prog: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:  # type: ignore[no-untyped-def]
    # Simulate a plain "pipx install pqcheckup" without the web extra.
    for name in list(sys.modules):
        if name.startswith("pqcheckup.web.") and name != "pqcheckup.web.launch":
            monkeypatch.delitem(sys.modules, name)
    # Block the web packages and any of their submodules other tests already imported.
    for name in [*list(sys.modules), "fastapi", "starlette"]:
        if name.split(".")[0] in launch.WEB_MODULES:
            monkeypatch.setitem(sys.modules, name, None)
    assert entry(["--help"]) == 1
    err = capsys.readouterr().err
    assert prog in err
    assert "pqcheckup[web] @ git+https://github.com/Kumail786/pqcheckup" in err
    assert "Traceback" not in err


def test_other_import_errors_are_not_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(sys.modules, "pqcheckup.web.app", raising=False)
    monkeypatch.setitem(sys.modules, "pqcheckup.web.app", None)
    with pytest.raises(ModuleNotFoundError):
        launch.web(["--help"])


def test_web_extra_present_runs_the_real_command(capsys: pytest.CaptureFixture[str]) -> None:
    pytest.importorskip("fastapi")
    with pytest.raises(SystemExit) as exc:
        launch.admin(["--help"])
    assert exc.value.code == 0
    assert "pqcheckup-admin" in capsys.readouterr().out
