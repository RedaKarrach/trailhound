"""Parser tests: every supported input format ends up as the same normalised events."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import duckdb
import pytest

from trailhound.identity import trace_origin
from trailhound.ingest import connect, detect_format, discover, ingest, require_events
from trailhound.simulate import generate
from trailhound.simulate.__init__ import to_lookup_event


@pytest.fixture(scope="module")
def records() -> list[dict[str, Any]]:
    chunks, _ = generate(seed=5, days=6, scenarios=("leaked-key",))
    events = [e for c in chunks for e in c]
    first = sorted(events, key=lambda e: e["eventTime"])[:3000]
    keys = [e for e in events if e["eventName"] == "CreateAccessKey"]
    leaked = {k["requestParameters"]["userName"] for k in keys}
    used = [e for e in events if e["userIdentity"].get("userName") in leaked and e not in first][:200]
    return first + keys + used


def _write(path: Path, text: str, gz: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if gz:
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


def _ids(con: duckdb.DuckDBPyConnection) -> set[str]:
    return {r[0] for r in con.execute("SELECT event_id FROM events").fetchall()}


def test_s3_gzip_records(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    half = len(records) // 2
    _write(tmp_path / "a" / "x.json.gz", json.dumps({"Records": records[:half]}), gz=True)
    _write(tmp_path / "a" / "y.json.gz", json.dumps({"Records": records[half:]}), gz=True)
    con = connect()
    stats = ingest(con, [tmp_path])
    assert stats.by_format == {"records": 2}
    assert stats.events == len({r["eventID"] for r in records})
    assert _ids(con) == {r["eventID"] for r in records}


def test_console_event_history_json(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    f = _write(tmp_path / "event_history.json", json.dumps({"Records": records}, indent=2))
    assert detect_format(f) == "records"
    con = connect()
    ingest(con, [f])
    assert _ids(con) == {r["eventID"] for r in records}


def test_lookup_events_cli_output(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    doc = {"Events": [to_lookup_event(r) for r in records]}
    f = _write(tmp_path / "lookup.json", json.dumps(doc))
    assert detect_format(f) == "event-history"
    con = connect()
    ingest(con, [f])
    assert _ids(con) == {r["eventID"] for r in records}
    # requestParameters survive the round trip through the CloudTrailEvent string.
    row = con.execute("SELECT count(*) FROM events WHERE request_parameters IS NOT NULL").fetchone()
    assert row and row[0] > 0


@pytest.mark.parametrize("name,gz", [("e.jsonl", False), ("e.ndjson", False), ("e.jsonl.gz", True)])
def test_json_lines(tmp_path: Path, records: list[dict[str, Any]], name: str, gz: bool) -> None:
    f = _write(tmp_path / name, "\n".join(json.dumps(r) for r in records) + "\n", gz=gz)
    assert detect_format(f) == "jsonl"
    con = connect()
    ingest(con, [f])
    assert _ids(con) == {r["eventID"] for r in records}


def test_jsonl_with_json_extension_is_sniffed(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    f = _write(tmp_path / "lines.json", "\n".join(json.dumps(r) for r in records[:20]))
    assert detect_format(f) == "jsonl"


def test_bare_array(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    f = _write(tmp_path / "arr.json", json.dumps(records))
    assert detect_format(f) == "array"
    con = connect()
    ingest(con, [f])
    assert len(_ids(con)) == len({r["eventID"] for r in records})


def test_duplicates_across_formats_are_dropped(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    _write(tmp_path / "s3" / "a.json.gz", json.dumps({"Records": records}), gz=True)
    _write(tmp_path / "copy.jsonl", "\n".join(json.dumps(r) for r in records))
    con = connect()
    stats = ingest(con, [tmp_path])
    unique = len({r["eventID"] for r in records})
    assert stats.records == 2 * len(records)
    assert stats.events == unique and stats.duplicates == 2 * len(records) - unique


def test_append_and_unknown_files(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    a = _write(tmp_path / "a.jsonl", "\n".join(json.dumps(r) for r in records[:100]))
    b = _write(tmp_path / "b" / "b.jsonl", "\n".join(json.dumps(r) for r in records[100:200]))
    junk = _write(tmp_path / "b" / "notes.json", json.dumps({"hello": "world"}))
    con = connect()
    ingest(con, [a])
    stats = ingest(con, [b.parent], append=True)
    assert str(junk) in stats.skipped
    assert len(_ids(con)) == len({r["eventID"] for r in records[:200]})


def test_normalised_columns(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    f = _write(tmp_path / "e.jsonl", "\n".join(json.dumps(r) for r in records))
    con = connect()
    ingest(con, [f])
    row = con.execute("""SELECT actor, principal, principal_name, success, read_only, ua_family
                         FROM events WHERE ui_type = 'AssumedRole' LIMIT 1""").fetchone()
    assert row is not None
    actor, principal, name, success, read_only, ua = row
    assert ":assumed-role/" in actor and principal.startswith("arn:aws:iam::") and "/" in name
    assert isinstance(success, bool) and read_only in {"true", "false"}
    assert "md/command#" not in ua
    denied = con.execute("SELECT count(*) FROM events WHERE NOT success").fetchone()
    assert denied and denied[0] > 0


def test_credentials_and_sessions(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    f = _write(tmp_path / "e.jsonl", "\n".join(json.dumps(r) for r in records))
    con = connect()
    ingest(con, [f])
    created = con.execute("""SELECT key_id, parent_key FROM credentials
                             WHERE issued_by_event = 'CreateAccessKey' AND parent_key LIKE 'AKIA%'""").fetchall()
    assert created
    origin = trace_origin(con, created[0][0])
    assert origin.chain[0]["key_id"] == created[0][0]
    assert origin.chain[1]["key_id"] == created[0][1]
    assert origin.root["kind"] == "long-term" and origin.root["parent_key"] is None
    temp = con.execute(
        "SELECT count(*) FROM credentials WHERE kind = 'temporary' AND issued_by_event IS NOT NULL"
    ).fetchone()
    assert temp and temp[0] > 0
    n = con.execute("SELECT count(*), sum(n_events) FROM sessions").fetchone()
    total = con.execute("SELECT count(*) FROM events").fetchone()
    assert n and total and n[0] > 1 and n[1] == total[0]


def test_trace_origin_unknown_key(
    con: duckdb.DuckDBPyConnection, tmp_path: Path, records: list[dict[str, Any]]
) -> None:
    f = _write(tmp_path / "e.jsonl", json.dumps(records[0]))
    ingest(con, [f])
    assert trace_origin(con, "AKIANOTSEENANYWHERE0").chain[0]["identity_arn"] is None


def test_missing_path_and_empty_db(tmp_path: Path) -> None:
    con = connect()
    with pytest.raises(FileNotFoundError):
        discover([tmp_path / "nope"])
    with pytest.raises(RuntimeError):
        require_events(con)


def test_detect_unknown(tmp_path: Path) -> None:
    assert detect_format(_write(tmp_path / "x.json", "not json")) == "unknown"
    assert detect_format(_write(tmp_path / "y.json", '{"a": 1}')) == "unknown"
