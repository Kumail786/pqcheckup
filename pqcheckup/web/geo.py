"""Approximate country from an IP, in memory, for an aggregate visit tally.

The app derives a two-letter country code from a request's IP using the bundled DB-IP
IP-to-Country Lite database (``data/dbip-country-lite.mmdb.gz``). The raw IP is never
stored: only an aggregate per-country count is kept (see ``Database.bump_country``).

The database ships gzip-compressed. :func:`load_resolver` decompresses it into a temp
file, opens it in ``MODE_MEMORY`` (the whole thing is read into memory) and removes the
temp file, so nothing is left on disk and no file handle stays open.

IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0. See ``data/README.md``.
"""

from __future__ import annotations

import gzip
import logging
import shutil
import tempfile
from pathlib import Path

import maxminddb

log = logging.getLogger("pqcheckup.web.geo")

_DATA_FILE = Path(__file__).parent / "data" / "dbip-country-lite.mmdb.gz"


class GeoResolver:
    """Wraps a maxminddb reader and returns an ISO country code, or ``None``."""

    def __init__(self, reader: maxminddb.Reader) -> None:
        self._reader = reader

    def country(self, ip: str) -> str | None:
        """The ISO 3166-1 alpha-2 code for ``ip``, or ``None`` for private or unknown IPs."""
        try:
            record = self._reader.get(ip)
        except (ValueError, maxminddb.InvalidDatabaseError):
            return None
        if not isinstance(record, dict):
            return None
        code = record.get("country", {}).get("iso_code")
        return code if isinstance(code, str) and code else None

    def close(self) -> None:
        self._reader.close()


def load_resolver(data_file: Path | None = None) -> GeoResolver | None:
    """Load the bundled database, or ``None`` if it is missing or cannot be read.

    A missing or broken database disables country counting rather than breaking the app.
    """
    source = data_file or _DATA_FILE
    if not source.exists():
        log.warning("geo database not found at %s; country counting disabled", source)
        return None
    tmp_path: str | None = None
    try:
        with (
            gzip.open(source, "rb") as src,
            tempfile.NamedTemporaryFile(suffix=".mmdb", delete=False) as dst,
        ):
            shutil.copyfileobj(src, dst)
            tmp_path = dst.name
        reader = maxminddb.open_database(tmp_path, maxminddb.MODE_MEMORY)
    except (OSError, maxminddb.InvalidDatabaseError) as exc:
        log.warning("could not load geo database: %s; country counting disabled", exc)
        return None
    finally:
        if tmp_path is not None:
            Path(tmp_path).unlink(missing_ok=True)
    return GeoResolver(reader)
