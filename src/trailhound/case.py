"""Cases: one folder per investigation, holding a DuckDB file and the reports.

cases/<name>/case.duckdb   events, credentials, sessions, findings, fetch log, metadata
cases/<name>/logs/         logs written by `trailhound simulate` (if used)
cases/<name>/report.html   reports written by `investigate` / `report`
"""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb

from .ingest import connect

CASES_ENV = "TRAILHOUND_CASES"
DEFAULT_CASE = "default"
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def cases_root() -> Path:
    return Path(os.environ.get(CASES_ENV, "cases"))


def case_dir(name: str) -> Path:
    if not _NAME.match(name):
        raise ValueError(f"invalid case name {name!r}: use letters, digits, '.', '_' or '-' (max 64)")
    return cases_root() / name


def resolve(name: str, db: Path | None = None) -> tuple[Path, Path]:
    """Return (case folder, database file). `db` overrides the case's own database."""
    folder = case_dir(name) if db is None else db.parent
    folder.mkdir(parents=True, exist_ok=True)
    return folder, db or folder / "case.duckdb"


def open_case(name: str, db: Path | None = None) -> tuple[Path, duckdb.DuckDBPyConnection]:
    folder, path = resolve(name, db)
    con = connect(path)
    con.execute("CREATE TABLE IF NOT EXISTS case_meta (key VARCHAR PRIMARY KEY, value VARCHAR)")
    con.execute("""CREATE TABLE IF NOT EXISTS fetch_log (
        fetched_at TIMESTAMP, account VARCHAR, source VARCHAR, attribute VARCHAR, value VARCHAR,
        regions VARCHAR[], api_calls BIGINT, events BIGINT, errors VARCHAR)""")
    if get_meta(con, "created") is None:
        set_meta(con, "created", datetime.now(UTC).isoformat())
        set_meta(con, "name", name)
    return folder, con


def set_meta(con: duckdb.DuckDBPyConnection, key: str, value: Any) -> None:
    con.execute("INSERT OR REPLACE INTO case_meta VALUES (?, ?)", [key, json.dumps(value)])


def get_meta(con: duckdb.DuckDBPyConnection, key: str) -> Any:
    row = con.execute("SELECT value FROM case_meta WHERE key = ?", [key]).fetchone()
    return json.loads(row[0]) if row else None
