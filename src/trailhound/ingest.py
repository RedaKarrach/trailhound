"""Load CloudTrail logs into DuckDB and normalise them into one `events` table.

Supported inputs (auto-detected per file, gzip or not):
  * S3 trail delivery: files holding {"Records": [...]} (AWSLogs/<acct>/CloudTrail/<region>/...)
  * Console event-history download: also {"Records": [...]}
  * `aws cloudtrail lookup-events` output: {"Events": [{..., "CloudTrailEvent": "<json string>"}]}
  * JSON Lines: one record per line (.jsonl / .ndjson)
  * A bare JSON array of records

Parsing happens inside DuckDB (read_json_objects + json_extract), not in Python, so a
million events load in seconds rather than minutes.
"""

from __future__ import annotations

import gzip
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import duckdb

SUFFIXES = (".json", ".json.gz", ".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz")
MAX_OBJECT = 64 * 1024 * 1024

# (column, JSON path) pairs extracted in one pass over each record.
STRING_FIELDS: list[tuple[str, str]] = [
    ("event_id", "$.eventID"),
    ("event_time_raw", "$.eventTime"),
    ("event_version", "$.eventVersion"),
    ("event_source", "$.eventSource"),
    ("event_name", "$.eventName"),
    ("aws_region", "$.awsRegion"),
    ("source_ip", "$.sourceIPAddress"),
    ("user_agent", "$.userAgent"),
    ("error_code", "$.errorCode"),
    ("error_message", "$.errorMessage"),
    ("event_type", "$.eventType"),
    ("event_category", "$.eventCategory"),
    ("read_only", "$.readOnly"),
    ("recipient_account_id", "$.recipientAccountId"),
    ("ui_type", "$.userIdentity.type"),
    ("ui_principal_id", "$.userIdentity.principalId"),
    ("ui_arn", "$.userIdentity.arn"),
    ("ui_account_id", "$.userIdentity.accountId"),
    ("access_key_id", "$.userIdentity.accessKeyId"),
    ("ui_user_name", "$.userIdentity.userName"),
    ("invoked_by", "$.userIdentity.invokedBy"),
    ("identity_provider", "$.userIdentity.identityProvider"),
    ("issuer_type", "$.userIdentity.sessionContext.sessionIssuer.type"),
    ("issuer_arn", "$.userIdentity.sessionContext.sessionIssuer.arn"),
    ("issuer_name", "$.userIdentity.sessionContext.sessionIssuer.userName"),
    ("mfa_authenticated", "$.userIdentity.sessionContext.attributes.mfaAuthenticated"),
    ("session_created", "$.userIdentity.sessionContext.attributes.creationDate"),
    ("source_identity", "$.userIdentity.sessionContext.sourceIdentity"),
    ("ec2_role_delivery", "$.userIdentity.sessionContext.ec2RoleDelivery"),
    ("vpc_endpoint_id", "$.vpcEndpointId"),
    ("console_session", "$.sessionCredentialFromConsole"),
]
JSON_FIELDS: list[tuple[str, str]] = [
    ("request_parameters", "$.requestParameters"),
    ("response_elements", "$.responseElements"),
    ("additional_event_data", "$.additionalEventData"),
    ("resources", "$.resources"),
]

EVENTS_COLUMNS = (
    [c for c, _ in STRING_FIELDS if c != "event_time_raw"]
    + ["event_time", "success", "actor", "principal", "principal_name", "ua_family", "is_aws_source"]
    + [c for c, _ in JSON_FIELDS]
    + ["raw", "src"]
)


@dataclass
class IngestStats:
    files: int = 0
    records: int = 0
    duplicates: int = 0
    events: int = 0
    skipped: list[str] = field(default_factory=list)
    by_format: dict[str, int] = field(default_factory=dict)
    seconds: float = 0.0


def connect(db: Path | str = ":memory:", threads: int | None = None) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(str(db))
    con.execute("SET TimeZone = 'UTC'")
    if threads:
        con.execute(f"SET threads = {int(threads)}")
    _macros(con)
    return con


def _macros(con: duckdb.DuckDBPyConnection) -> None:
    # IPv4 to integer, so CIDR checks work without the inet extension (which would need a download).
    con.execute("""
        CREATE OR REPLACE MACRO th_ip4(s) AS
        CASE WHEN regexp_full_match(coalesce(s, ''), '\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}')
             THEN (CAST(split_part(s, '.', 1) AS BIGINT) * 16777216 + CAST(split_part(s, '.', 2) AS BIGINT) * 65536
                   + CAST(split_part(s, '.', 3) AS BIGINT) * 256 + CAST(split_part(s, '.', 4) AS BIGINT))
             ELSE NULL END
    """)


def _open_text(path: Path, n: int = 8192) -> str:
    opener = gzip.open if path.name.lower().endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            return str(fh.read(n))
    except (OSError, EOFError):
        return ""


def detect_format(path: Path) -> str:
    """Return one of: records, event-history, jsonl, array, unknown."""
    name = path.name.lower()
    if name.endswith((".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz")):
        return "jsonl"
    head = _open_text(path).lstrip("\ufeff \t\r\n")
    if head.startswith("["):
        return "array"
    if not head.startswith("{"):
        return "unknown"
    first_line = head.split("\n", 1)[0]
    if '"Records"' in head[:4096]:
        return "records"
    if '"Events"' in head[:4096] and '"CloudTrailEvent"' in head:
        return "event-history"
    if '"eventName"' in first_line and '"eventTime"' in first_line:
        return "jsonl"
    return "unknown"


def discover(paths: Iterable[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files.extend(sorted(f for f in p.rglob("*") if f.is_file() and f.name.lower().endswith(SUFFIXES)))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(p)
    return files


def _sql_list(files: Sequence[Path]) -> str:
    return "[" + ", ".join("'" + str(f).replace("\\", "/").replace("'", "''") + "'" for f in files) + "]"


def _load_raw(con: duckdb.DuckDBPyConnection, fmt: str, files: Sequence[Path]) -> None:
    src = _sql_list(files)
    opts = f"filename = true, maximum_object_size = {MAX_OBJECT}"
    if fmt == "records":
        sql = f"""INSERT INTO raw SELECT unnest(json_extract(json, '$.Records[*]')), filename
                  FROM read_json_objects({src}, format = 'unstructured', {opts})"""
    elif fmt == "event-history":
        sql = f"""INSERT INTO raw SELECT json(json_extract_string(e, '$.CloudTrailEvent')), filename
                  FROM (SELECT unnest(json_extract(json, '$.Events[*]')) AS e, filename
                        FROM read_json_objects({src}, format = 'unstructured', {opts}))"""
    elif fmt == "jsonl":
        sql = f"""INSERT INTO raw SELECT json, filename
                  FROM read_json_objects({src}, format = 'newline_delimited', {opts})"""
    elif fmt == "array":
        sql = f"""INSERT INTO raw SELECT json, filename FROM read_json_objects({src}, format = 'array', {opts})"""
    else:
        raise ValueError(fmt)
    con.execute(sql)


def _normalise_sql() -> str:
    paths = ", ".join(f"'{p}'" for _, p in STRING_FIELDS)
    jpaths = ", ".join(f"'{p}'" for _, p in JSON_FIELDS)
    s_cols = ",\n    ".join(f"nullif(s[{i + 1}], '') AS {c}" for i, (c, _) in enumerate(STRING_FIELDS))
    j_cols = ",\n    ".join(f"j[{i + 1}] AS {c}" for i, (c, _) in enumerate(JSON_FIELDS))
    return f"""
WITH x AS (
  SELECT json_extract_string(rec, [{paths}]) AS s, json_extract(rec, [{jpaths}]) AS j, rec, src FROM raw
), y AS (
  SELECT
    {s_cols},
    {j_cols},
    rec AS raw, src
  FROM x
)
SELECT
  * EXCLUDE (event_time_raw, read_only),
  lower(read_only) AS read_only,
  try_cast(replace(event_time_raw, 'Z', '') AS TIMESTAMP) AS event_time,
  error_code IS NULL
    AND coalesce(json_extract_string(response_elements, '$.ConsoleLogin'), 'Success') = 'Success' AS success,
  CASE
    WHEN ui_type = 'AWSService' THEN coalesce(invoked_by, 'aws-service')
    WHEN ui_type IN ('WebIdentityUser', 'SAMLUser') THEN 'federated:' || coalesce(identity_provider, '')
                                                         || ':' || coalesce(ui_user_name, '')
    WHEN ui_arn IS NOT NULL THEN ui_arn
    WHEN invoked_by IS NOT NULL THEN invoked_by
    ELSE coalesce(ui_principal_id, ui_type, 'unknown')
  END AS actor,
  CASE
    WHEN ui_type = 'AssumedRole' AND issuer_arn IS NOT NULL THEN issuer_arn
    WHEN ui_type = 'AWSService' THEN coalesce(invoked_by, 'aws-service')
    WHEN ui_arn IS NOT NULL THEN ui_arn
    ELSE coalesce(invoked_by, ui_principal_id, ui_type, 'unknown')
  END AS principal,
  CASE
    WHEN ui_type = 'Root' THEN 'root'
    WHEN ui_type = 'IAMUser' THEN ui_user_name
    WHEN ui_type = 'AssumedRole' THEN coalesce(issuer_name, '') || '/' || split_part(ui_principal_id, ':', 2)
    ELSE coalesce(ui_user_name, invoked_by, ui_type)
  END AS principal_name,
  trim(regexp_replace(coalesce(user_agent, ''), '\\s*(md/command#|command/)\\S*', '', 'g')) AS ua_family,
  (source_ip LIKE '%.amazonaws.com' OR source_ip LIKE 'AWS Internal%') AS is_aws_source
FROM y
"""


def ingest(con: duckdb.DuckDBPyConnection, paths: Iterable[Path], *, append: bool = False) -> IngestStats:
    """Read every supported file under `paths` into the `events` table."""
    started = time.perf_counter()
    stats = IngestStats()
    files = discover(paths)
    groups: dict[str, list[Path]] = {}
    for f in files:
        fmt = detect_format(f)
        if fmt == "unknown":
            stats.skipped.append(str(f))
            continue
        groups.setdefault(fmt, []).append(f)
    stats.files = sum(len(v) for v in groups.values())
    con.execute("CREATE OR REPLACE TEMP TABLE raw (rec JSON, src VARCHAR)")
    for fmt, fs in groups.items():
        for i in range(0, len(fs), 2000):
            _load_raw(con, fmt, fs[i : i + 2000])
        stats.by_format[fmt] = len(fs)
    if append and _has_table(con, "events"):
        con.execute("INSERT INTO raw SELECT raw, src FROM events")
    row = con.execute("SELECT count(*) FROM raw").fetchone()
    stats.records = int(row[0]) if row else 0
    con.execute(f"CREATE OR REPLACE TABLE events AS {_normalise_sql()}")
    # De-duplicate by eventID only when needed: the window over wide rows is the slowest step.
    row = con.execute("SELECT count(event_id) - count(DISTINCT event_id) FROM events").fetchone()
    if row and row[0]:
        con.execute(
            "CREATE OR REPLACE TABLE events AS SELECT * FROM events "
            "QUALIFY event_id IS NULL OR row_number() OVER (PARTITION BY event_id ORDER BY src) = 1"
        )
    con.execute("DROP TABLE raw")
    row = con.execute("SELECT count(*) FROM events").fetchone()
    stats.events = int(row[0]) if row else 0
    stats.duplicates = stats.records - stats.events
    from .identity import build_derived

    build_derived(con)
    stats.seconds = time.perf_counter() - started
    return stats


def _has_table(con: duckdb.DuckDBPyConnection, name: str) -> bool:
    row = con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ?", [name]).fetchone()
    return bool(row and row[0])


def require_events(con: duckdb.DuckDBPyConnection) -> None:
    if not _has_table(con, "events"):
        raise RuntimeError("no events loaded; run `trailhound ingest <path> --db <file>` first")
