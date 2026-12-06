"""Entry points for ``pqcheckup-web`` and ``pqcheckup-admin``.

Both need the optional ``web`` extra (FastAPI, Uvicorn, Jinja2). A plain
``pipx install`` of the CLI still creates these two commands, so without the
extra they explain what to install instead of crashing with a traceback.
This module imports nothing outside the standard library at import time.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence

# Top-level modules that only the ``web`` extra provides (plus their own dependencies).
WEB_MODULES = frozenset(
    {
        "fastapi",
        "starlette",
        "uvicorn",
        "jinja2",
        "multipart",
        "python_multipart",
        "anyio",
        "pydantic",
    }
)

INSTALL_HINT = """\
{prog} needs the optional web dependencies (FastAPI, Uvicorn, Jinja2).
Install the package with the "web" extra, for example:
  pipx install --force 'pqcheckup[web] @ git+https://github.com/Kumail786/pqcheckup'
or, from a clone of the repository:
  pip install -e '.[web]'
"""


def _missing_web_extra(exc: ModuleNotFoundError) -> bool:
    return bool(exc.name) and exc.name.split(".")[0] in WEB_MODULES


def _explain(prog: str, exc: ModuleNotFoundError) -> int:
    sys.stderr.write(f"{prog}: missing module {exc.name!r}.\n")
    sys.stderr.write(INSTALL_HINT.format(prog=prog))
    return 1


def web(argv: Sequence[str] | None = None) -> int:
    """``pqcheckup-web``: run the web app, or explain the missing extra."""
    try:
        from pqcheckup.web.app import run
    except ModuleNotFoundError as exc:
        if _missing_web_extra(exc):
            return _explain("pqcheckup-web", exc)
        raise
    run(argv)
    return 0


def admin(argv: Sequence[str] | None = None) -> int:
    """``pqcheckup-admin``: run the admin tool, or explain the missing extra."""
    try:
        from pqcheckup.web.admin import main
    except ModuleNotFoundError as exc:
        if _missing_web_extra(exc):
            return _explain("pqcheckup-admin", exc)
        raise
    return main(argv)
