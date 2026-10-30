"""Identity resolution and session reconstruction.

`credentials`: one row per access key ID seen anywhere: who used it, who issued it
  (CreateAccessKey, AssumeRole*, GetSessionToken, GetFederationToken) and with which
  parent key, so temporary credentials can be traced back to a long-term identity.
`sessions`: events grouped by (actor, source IP, user-agent family) and split when the
  gap between two events exceeds SESSION_GAP_MINUTES.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import duckdb

SESSION_GAP_MINUTES = 30
STS_ISSUERS = ("AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetSessionToken",
               "GetFederationToken")


def build_derived(con: duckdb.DuckDBPyConnection, gap_minutes: int = SESSION_GAP_MINUTES) -> None:
    issuers = ", ".join(f"'{n}'" for n in STS_ISSUERS)
    con.execute(f"""
CREATE OR REPLACE TABLE credentials AS
WITH used AS (
  SELECT access_key_id AS key_id,
         mode(actor) AS identity_arn, mode(principal) AS principal_arn, mode(ui_type) AS identity_type,
         min(event_time) AS first_seen, max(event_time) AS last_seen, count(*) AS n_events,
         count(*) FILTER (WHERE NOT success) AS n_failed,
         list(DISTINCT source_ip ORDER BY source_ip) AS source_ips
  FROM events WHERE access_key_id IS NOT NULL GROUP BY access_key_id
), issued AS (
  SELECT json_extract_string(response_elements, '$.accessKey.accessKeyId') AS key_id,
         event_name AS issued_by_event, event_id AS issued_event_id, event_time AS issued_at,
         access_key_id AS parent_key, actor AS issued_by,
         'arn:aws:iam::' || coalesce(recipient_account_id, ui_account_id, '') || ':user/'
           || json_extract_string(response_elements, '$.accessKey.userName') AS owner_arn
  FROM events WHERE event_name = 'CreateAccessKey' AND success
    AND json_extract_string(response_elements, '$.accessKey.accessKeyId') IS NOT NULL
  UNION ALL
  SELECT json_extract_string(response_elements, '$.credentials.accessKeyId'),
         event_name, event_id, event_time, access_key_id, actor,
         coalesce(json_extract_string(response_elements, '$.assumedRoleUser.arn'),
                  json_extract_string(response_elements, '$.federatedUser.arn'), actor)
  FROM events WHERE event_source = 'sts.amazonaws.com' AND event_name IN ({issuers}) AND success
    AND json_extract_string(response_elements, '$.credentials.accessKeyId') IS NOT NULL
), issued1 AS (
  SELECT * FROM issued QUALIFY row_number() OVER (PARTITION BY key_id ORDER BY issued_at) = 1
)
SELECT coalesce(u.key_id, i.key_id) AS key_id,
       CASE WHEN coalesce(u.key_id, i.key_id) LIKE 'ASIA%' THEN 'temporary'
            WHEN coalesce(u.key_id, i.key_id) LIKE 'AKIA%' THEN 'long-term' ELSE 'unknown' END AS kind,
       coalesce(u.identity_arn, i.owner_arn) AS identity_arn, u.principal_arn, u.identity_type,
       u.first_seen, u.last_seen, coalesce(u.n_events, 0) AS n_events, coalesce(u.n_failed, 0) AS n_failed,
       coalesce(u.source_ips, []) AS source_ips,
       i.issued_by_event, i.issued_event_id, i.issued_at, i.parent_key, i.issued_by
FROM used u FULL OUTER JOIN issued1 i ON u.key_id = i.key_id
""")
    con.execute(f"""
CREATE OR REPLACE TABLE event_sessions AS
WITH s AS (
  SELECT event_id, event_time, actor, coalesce(source_ip, '') AS source_ip, ua_family,
         CASE WHEN lag(event_time) OVER w IS NULL
                OR event_time - lag(event_time) OVER w > INTERVAL {int(gap_minutes)} MINUTE
              THEN 1 ELSE 0 END AS brk
  FROM events WINDOW w AS (PARTITION BY actor, source_ip, ua_family ORDER BY event_time, event_id)
), n AS (
  SELECT *, sum(brk) OVER (PARTITION BY actor, source_ip, ua_family ORDER BY event_time, event_id
                           ROWS UNBOUNDED PRECEDING) AS seq
  FROM s
)
SELECT event_id, substr(md5(actor || '|' || source_ip || '|' || ua_family || '|' || seq), 1, 12) AS session_id
FROM n
""")
    con.execute("""
CREATE OR REPLACE TABLE sessions AS
SELECT s.session_id, any_value(e.actor) AS actor, any_value(e.principal) AS principal,
       any_value(e.principal_name) AS principal_name, any_value(e.source_ip) AS source_ip,
       any_value(e.ua_family) AS user_agent, min(e.event_time) AS started, max(e.event_time) AS ended,
       count(*) AS n_events, count(*) FILTER (WHERE NOT e.success) AS n_failed,
       count(DISTINCT e.event_name) AS n_distinct_actions,
       list(DISTINCT e.access_key_id) FILTER (WHERE e.access_key_id IS NOT NULL) AS access_keys,
       list(DISTINCT e.event_source) AS services
FROM event_sessions s JOIN events e USING (event_id)
GROUP BY s.session_id
""")


@dataclass
class Origin:
    key_id: str
    chain: list[dict[str, Any]]

    @property
    def root(self) -> dict[str, Any]:
        return self.chain[-1] if self.chain else {}


def credential(con: duckdb.DuckDBPyConnection, key_id: str) -> dict[str, Any] | None:
    cur = con.execute("SELECT * FROM credentials WHERE key_id = ?", [key_id])
    row = cur.fetchone()
    if row is None:
        return None
    cols = [d[0] for d in cur.description]
    return dict(zip(cols, row, strict=True))


def trace_origin(con: duckdb.DuckDBPyConnection, key_id: str, max_hops: int = 10) -> Origin:
    """Follow parent keys upwards: ASIA key -> key that called AssumeRole -> ... -> long-term key."""
    chain: list[dict[str, Any]] = []
    seen: set[str] = set()
    current: str | None = key_id
    while current and current not in seen and len(chain) < max_hops:
        seen.add(current)
        cred = credential(con, current)
        if cred is None:
            chain.append({"key_id": current, "identity_arn": None, "issued_by_event": None})
            break
        chain.append(cred)
        current = cred.get("parent_key")
    return Origin(key_id=key_id, chain=chain)
