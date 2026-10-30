"""Run compiled rules against `events` and roll matches up into findings.

Every rule's matches are grouped by its `group_by` fields (default: the actor) and
split into clusters wherever two matches are further apart than the cluster gap
(`cluster_gap`, or `aggregate.window` for bursts). Each cluster is one finding.

  * plain rules: every cluster is a finding;
  * burst rules: only clusters with >= min_count events (and >= min_distinct values);
  * new_value rules: only events whose `field` value was first seen for that group after
    the learning period, for groups that were already active during it.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import duckdb

from .. import attack
from .compiler import field_sql
from .rules import SEVERITIES, SEVERITY_WEIGHT, Rule

MAX_EVENT_IDS = 500


@dataclass
class Finding:
    id: str
    rule_id: str
    title: str
    severity: str
    techniques: list[str]
    tactics: list[str]
    group: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    failed_count: int
    actors: list[str]
    source_ips: list[str]
    access_keys: list[str]
    event_ids: list[str]
    description: str = ""
    source: str = "native"

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT[self.severity]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "techniques": [{"id": t, "name": attack.name(t), "url": attack.url(t)} for t in self.techniques],
            "tactics": self.tactics,
            "group": self.group,
            "first_seen": self.first_seen.isoformat() + "Z",
            "last_seen": self.last_seen.isoformat() + "Z",
            "event_count": self.event_count,
            "failed_count": self.failed_count,
            "actors": self.actors,
            "source_ips": self.source_ips,
            "access_keys": self.access_keys,
            "event_ids": self.event_ids[:MAX_EVENT_IDS],
            "description": self.description,
            "source": self.source,
        }


@dataclass
class DetectionRun:
    findings: list[Finding] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    rules_run: int = 0
    seconds: float = 0.0


def rule_sql(rule: Rule) -> str:
    cond = rule.condition_sql()
    group = rule.group_sql()
    agg = rule.aggregate
    distinct = field_sql(agg.distinct_field) if agg and agg.distinct_field else "NULL"
    value = field_sql(agg.field) if agg and agg.field else "NULL"
    gap = agg.window if agg and agg.type == "burst" else rule.cluster_gap
    base = f"""
WITH m AS (
  SELECT event_id, event_time, {group} AS g, CAST({distinct} AS VARCHAR) AS dv, CAST({value} AS VARCHAR) AS v,
         actor, source_ip, access_key_id, success
  FROM events WHERE {cond}
)"""
    if agg and agg.type == "new_value":
        base += f""",
fv AS (SELECT g, v, min(event_time) AS fs FROM m GROUP BY g, v),
fg AS (SELECT g, min(event_time) AS gs FROM m GROUP BY g),
lb AS (SELECT min(event_time) + INTERVAL {int(agg.learning)} SECOND AS le FROM events),
m2 AS (
  SELECT m.event_id, m.event_time, m.g || ' -> ' || coalesce(m.v, '-') AS g, m.dv, m.actor, m.source_ip,
         m.access_key_id, m.success
  FROM m JOIN fv USING (g, v) JOIN fg USING (g), lb
  WHERE fv.fs >= lb.le AND fg.gs < lb.le AND m.v IS NOT NULL
)"""
    else:
        base += ", m2 AS (SELECT * EXCLUDE (v) FROM m)"
    min_count = agg.min_count if agg and agg.type == "burst" else 1
    min_distinct = agg.min_distinct if agg and agg.type == "burst" else 0
    return (
        base
        + f""",
c AS (
  SELECT *, CASE WHEN lag(event_time) OVER w IS NULL
                   OR event_time - lag(event_time) OVER w > INTERVAL {int(gap)} SECOND THEN 1 ELSE 0 END AS brk
  FROM m2 WINDOW w AS (PARTITION BY g ORDER BY event_time, event_id)
), k AS (
  SELECT *, sum(brk) OVER (PARTITION BY g ORDER BY event_time, event_id ROWS UNBOUNDED PRECEDING) AS cl FROM c
)
SELECT g, min(event_time), max(event_time), count(*), count(*) FILTER (WHERE NOT success),
       list(DISTINCT actor ORDER BY actor), list(DISTINCT source_ip ORDER BY source_ip),
       list(DISTINCT access_key_id ORDER BY access_key_id) FILTER (WHERE access_key_id IS NOT NULL),
       list(event_id ORDER BY event_time, event_id)
FROM k GROUP BY g, cl
HAVING count(*) >= {int(min_count)} AND count(DISTINCT dv) >= {int(min_distinct)}
ORDER BY 2
"""
    )


def _finding_id(rule_id: str, group: str, first: datetime) -> str:
    return hashlib.sha1(f"{rule_id}|{group}|{first.isoformat()}".encode()).hexdigest()[:12]


def run_rule(con: duckdb.DuckDBPyConnection, rule: Rule) -> list[Finding]:
    rows = con.execute(rule_sql(rule)).fetchall()
    tactics = rule.tactics or sorted({t for tech in rule.attack for t in attack.tactics(tech)})
    out = []
    for g, first, last, count, failed, actors, ips, keys, ids in rows:
        out.append(
            Finding(
                id=_finding_id(rule.id, g, first),
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                techniques=list(rule.attack),
                tactics=tactics,
                group=g,
                first_seen=first,
                last_seen=last,
                event_count=int(count),
                failed_count=int(failed),
                actors=list(actors or []),
                source_ips=[i for i in (ips or []) if i],
                access_keys=list(keys or []),
                event_ids=list(ids),
                description=rule.description,
                source=rule.source,
            )
        )
    return out


def run_rules(con: duckdb.DuckDBPyConnection, rules: list[Rule], *, store: bool = True) -> DetectionRun:
    started = time.perf_counter()
    run = DetectionRun()
    for rule in rules:
        t0 = time.perf_counter()
        try:
            run.findings.extend(run_rule(con, rule))
        except duckdb.Error as exc:
            run.errors[rule.id] = str(exc).splitlines()[0]
        run.timings[rule.id] = time.perf_counter() - t0
        run.rules_run += 1
    run.findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.first_seen))
    if store:
        store_findings(con, run.findings)
    run.seconds = time.perf_counter() - started
    return run


def store_findings(con: duckdb.DuckDBPyConnection, findings: list[Finding]) -> None:
    con.execute("""CREATE OR REPLACE TABLE findings (
        id VARCHAR, rule_id VARCHAR, title VARCHAR, severity VARCHAR, techniques VARCHAR[], tactics VARCHAR[],
        grp VARCHAR, first_seen TIMESTAMP, last_seen TIMESTAMP, event_count BIGINT, failed_count BIGINT,
        actors VARCHAR[], source_ips VARCHAR[], access_keys VARCHAR[], description VARCHAR, source VARCHAR)""")
    con.execute("CREATE OR REPLACE TABLE finding_events (finding_id VARCHAR, event_id VARCHAR)")
    if not findings:
        return
    con.executemany(
        "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            [
                f.id,
                f.rule_id,
                f.title,
                f.severity,
                f.techniques,
                f.tactics,
                f.group,
                f.first_seen,
                f.last_seen,
                f.event_count,
                f.failed_count,
                f.actors,
                f.source_ips,
                f.access_keys,
                f.description,
                f.source,
            ]
            for f in findings
        ],
    )
    fids = [f.id for f in findings for _ in f.event_ids]
    eids = [e for f in findings for e in f.event_ids]
    con.execute("INSERT INTO finding_events SELECT unnest($1::VARCHAR[]), unnest($2::VARCHAR[])", [fids, eids])


def load_findings(con: duckdb.DuckDBPyConnection) -> list[Finding]:
    rows = con.execute("""
        SELECT f.*, (SELECT list(event_id) FROM finding_events fe WHERE fe.finding_id = f.id) FROM findings f
    """).fetchall()
    out = []
    for fid, rid, title, sev, techs, tacs, grp, first, last, cnt, failed, actors, ips, keys, desc, src, ids in rows:
        out.append(
            Finding(
                fid,
                rid,
                title,
                sev,
                list(techs),
                list(tacs),
                grp,
                first,
                last,
                cnt,
                failed,
                list(actors),
                list(ips),
                list(keys),
                list(ids or []),
                desc,
                src,
            )
        )
    out.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.first_seen))
    return out
