"""``python -m pqcheckup`` (same as the ``pqcheckup`` console script)."""

from __future__ import annotations

from pqcheckup.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
