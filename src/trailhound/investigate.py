"""Blast-radius investigation: start from a key, principal or IP and follow the trail.

Breadth-first over "leads". Each lead selects a set of events; the successful events of
a lead can create new leads:

  CreateAccessKey            -> the new key (not the whole user: the user may be a victim)
  CreateUser                 -> everything the new user does
  Create/UpdateLoginProfile  -> console activity of that user after the change
  AssumeRole*/GetSessionToken/GetFederationToken -> the temporary key that was issued
  CreateFunction*            -> the function's role session (role/<function name>)

Pivoted leads only include events at or after the moment they were created, a depth
limit stops runaway chains, and a visited set prevents loops.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import duckdb

from . import graph
from .detect.engine import Finding
from .identity import trace_origin
from .resources import extract

EVENT_COLUMNS = (
    "event_id, event_time, event_source, event_name, aws_region, source_ip, user_agent, ua_family, "
    "error_code, success, read_only, ui_type, actor, principal, principal_name, access_key_id, "
    "ui_user_name, recipient_account_id, CAST(request_parameters AS VARCHAR) AS request_parameters, "
    "CAST(response_elements AS VARCHAR) AS response_elements, "
    "CAST(resources AS VARCHAR) AS resources"
)
STS_ISSUERS = {"AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetSessionToken", "GetFederationToken"}
DEFAULT_MAX_DEPTH = 4


@dataclass(frozen=True)
class Lead:
    kind: str  # access_key | user | console | principal | ip
    value: str

    @property
    def label(self) -> str:
        names = {"access_key": "key", "user": "user", "console": "console of", "principal": "principal", "ip": "ip"}
        return f"{names.get(self.kind, self.kind)} {self.value}"


@dataclass
class LeadResult:
    lead: Lead
    depth: int
    via: str
    via_event_id: str | None = None
    parent: str | None = None
    since: datetime | None = None
    event_count: int = 0
    failed_count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    pivots: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "lead": self.lead.label,
            "kind": self.lead.kind,
            "value": self.lead.value,
            "depth": self.depth,
            "via": self.via,
            "via_event_id": self.via_event_id,
            "parent": self.parent,
            "since": _iso(self.since),
            "event_count": self.event_count,
            "failed_count": self.failed_count,
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
            "pivots": self.pivots,
        }


def _iso(t: datetime | None) -> str | None:
    return t.isoformat() + "Z" if t else None


def _json(value: str | None) -> Any:
    if not value:
        return None
    try:
        return json.loads(value)
    except ValueError:
        return None


@dataclass
class Investigation:
    seeds: list[str]
    max_depth: int
    window: tuple[datetime | None, datetime | None]
    leads: list[LeadResult] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    origins: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    # ----------------------------------------------------------- summaries
    @property
    def first_seen(self) -> datetime | None:
        return min((e["event_time"] for e in self.events), default=None)

    @property
    def last_seen(self) -> datetime | None:
        return max((e["event_time"] for e in self.events), default=None)

    def actions(self) -> list[dict[str, Any]]:
        agg: dict[tuple[str, str], dict[str, Any]] = {}
        for e in self.events:
            k = (e["event_source"], e["event_name"])
            a = agg.setdefault(
                k,
                {
                    "event_source": k[0],
                    "event_name": k[1],
                    "count": 0,
                    "success": 0,
                    "denied": 0,
                    "errors": Counter(),
                    "first": e["event_time"],
                    "last": e["event_time"],
                },
            )
            a["count"] += 1
            if e["success"]:
                a["success"] += 1
            else:
                a["denied"] += 1
                a["errors"][e["error_code"] or "Failure"] += 1
            a["first"] = min(a["first"], e["event_time"])
            a["last"] = max(a["last"], e["event_time"])
        out = []
        for a in sorted(agg.values(), key=lambda x: (x["first"], x["event_name"])):
            out.append({**a, "errors": dict(a["errors"]), "first": _iso(a["first"]), "last": _iso(a["last"])})
        return out

    def resources(self) -> list[dict[str, Any]]:
        agg: dict[tuple[str, str], dict[str, Any]] = {}
        objects: Counter[str] = Counter()
        for e in self.events:
            if e["event_name"] == "GetObject" and e["success"]:
                objects[str((_json(e["request_parameters"]) or {}).get("bucketName"))] += 1
            for rtype, name in extract(e["event_source"], e["request_parameters"], e["resources"]):
                r = agg.setdefault(
                    (rtype, name),
                    {
                        "type": rtype,
                        "name": name,
                        "actions": Counter(),
                        "success": 0,
                        "denied": 0,
                        "first": e["event_time"],
                        "last": e["event_time"],
                    },
                )
                r["actions"][e["event_name"]] += 1
                r["success" if e["success"] else "denied"] += 1
                r["first"] = min(r["first"], e["event_time"])
                r["last"] = max(r["last"], e["event_time"])
        out = []
        for r in sorted(agg.values(), key=lambda x: (x["type"], x["name"])):
            read = objects[r["name"]] if r["type"] == "s3-bucket" else 0
            out.append(
                {
                    **r,
                    "actions": dict(r["actions"]),
                    "first": _iso(r["first"]),
                    "last": _iso(r["last"]),
                    "objects_read": read,
                }
            )
        return out

    def _counter(self, key: str) -> list[dict[str, Any]]:
        agg: dict[str, dict[str, Any]] = {}
        for e in self.events:
            v = e[key] or "-"
            a = agg.setdefault(
                v, {"value": v, "count": 0, "failed": 0, "first": e["event_time"], "last": e["event_time"]}
            )
            a["count"] += 1
            a["failed"] += 0 if e["success"] else 1
            a["first"] = min(a["first"], e["event_time"])
            a["last"] = max(a["last"], e["event_time"])
        return [
            {**a, "first": _iso(a["first"]), "last": _iso(a["last"])}
            for a in sorted(agg.values(), key=lambda x: -x["count"])
        ]

    def source_ips(self) -> list[dict[str, Any]]:
        return self._counter("source_ip")

    def user_agents(self) -> list[dict[str, Any]]:
        return self._counter("ua_family")

    def identities(self) -> list[dict[str, Any]]:
        return self._counter("actor")

    def access_keys(self) -> list[dict[str, Any]]:
        rows = [r for r in self._counter("access_key_id") if r["value"] != "-"]
        for r in rows:
            r["origin"] = self.origins.get(r["value"], [])
        return rows

    def created(self) -> list[dict[str, Any]]:
        """Identities and credentials created inside the scope (things to delete)."""
        out = []
        for e in self.events:
            if not e["success"]:
                continue
            req = _json(e["request_parameters"]) or {}
            resp = _json(e["response_elements"]) or {}
            name = e["event_name"]
            item: dict[str, Any] | None = None
            if name == "CreateUser":
                item = {"type": "iam-user", "name": req.get("userName")}
            elif name == "CreateAccessKey":
                key = resp.get("accessKey") or {}
                item = {"type": "access-key", "name": key.get("accessKeyId"), "owner": key.get("userName")}
            elif name in {"CreateLoginProfile", "UpdateLoginProfile"}:
                item = {"type": "login-profile", "name": req.get("userName")}
            elif name.startswith("CreateFunction"):
                item = {"type": "lambda-function", "name": req.get("functionName"), "role": req.get("role")}
            elif name in {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"}:
                target = req.get("userName") or req.get("roleName") or req.get("groupName")
                item = {"type": "policy-attachment", "name": req.get("policyArn"), "target": target}
            elif name in {"PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"}:
                target = req.get("userName") or req.get("roleName") or req.get("groupName")
                item = {"type": "inline-policy", "name": req.get("policyName"), "target": target}
            elif name == "PutBucketPolicy":
                item = {"type": "bucket-policy", "name": req.get("bucketName")}
            elif name == "DeactivateMFADevice":
                item = {"type": "mfa-deactivated", "name": req.get("userName")}
            elif name in {"StopLogging", "DeleteTrail", "PutEventSelectors"}:
                item = {"type": "trail-change", "name": req.get("name") or req.get("trailName"), "action": name}
            elif name == "DeletePublicAccessBlock":
                item = {"type": "public-access-block-removed", "name": req.get("bucketName")}
            if item:
                item.update({"event": name, "event_id": e["event_id"], "time": _iso(e["event_time"]), "by": e["actor"]})
                out.append(item)
        return out

    def techniques(self) -> list[str]:
        return sorted({t for f in self.findings for t in f.techniques})

    def to_dict(self, max_events: int = 5000) -> dict[str, Any]:
        ok = sum(1 for e in self.events if e["success"])
        return {
            "kind": "trailhound-investigation",
            "seeds": self.seeds,
            "max_depth": self.max_depth,
            "window": [_iso(self.window[0]), _iso(self.window[1])],
            "summary": {
                "events": len(self.events),
                "success": ok,
                "failed": len(self.events) - ok,
                "first_seen": _iso(self.first_seen),
                "last_seen": _iso(self.last_seen),
                "identities": len(self.identities()),
                "access_keys": len(self.access_keys()),
                "source_ips": len(self.source_ips()),
                "leads": len(self.leads),
                "findings": len(self.findings),
                "techniques": self.techniques(),
            },
            "leads": [lr.to_dict() for lr in self.leads],
            "skipped_leads": self.skipped,
            "actions": self.actions(),
            "resources": self.resources(),
            "source_ips": self.source_ips(),
            "user_agents": self.user_agents(),
            "identities": self.identities(),
            "access_keys": self.access_keys(),
            "created": self.created(),
            "findings": [f.to_dict() for f in self.findings],
            "graph": graph.build(self),
            "timeline": [_event_out(e) for e in self.events[:max_events]],
            "timeline_truncated": len(self.events) > max_events,
        }


def _event_out(e: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": e["event_id"],
        "time": _iso(e["event_time"]),
        "source": e["event_source"],
        "name": e["event_name"],
        "region": e["aws_region"],
        "source_ip": e["source_ip"],
        "actor": e["actor"],
        "access_key_id": e["access_key_id"],
        "success": e["success"],
        "error_code": e["error_code"],
        "lead": e.get("_lead"),
        "request": _json(e["request_parameters"]),
    }


class Investigator:
    def __init__(
        self,
        con: duckdb.DuckDBPyConnection,
        *,
        max_depth: int = DEFAULT_MAX_DEPTH,
        since: datetime | None = None,
        until: datetime | None = None,
        findings: list[Finding] | None = None,
    ) -> None:
        self.con = con
        self.max_depth = max_depth
        self.since = since
        self.until = until
        self.all_findings = findings or []

    def _where(self, lead: Lead) -> tuple[str, list[Any]]:
        if lead.kind == "access_key":
            return "access_key_id = ?", [lead.value]
        if lead.kind == "user":
            return "ui_type = 'IAMUser' AND ui_user_name = ?", [lead.value]
        if lead.kind == "console":
            return (
                "ui_type = 'IAMUser' AND ui_user_name = ? AND (event_name = 'ConsoleLogin' OR console_session = 'true')"
            ), [lead.value]
        if lead.kind == "principal":
            if lead.value == "root":
                return "ui_type = 'Root'", []
            return "(actor = ? OR principal = ?)", [lead.value, lead.value]
        if lead.kind == "ip":
            return "source_ip = ?", [lead.value]
        raise ValueError(f"unknown lead kind {lead.kind}")

    def _events(self, lead: Lead, since: datetime | None) -> list[dict[str, Any]]:
        where, params = self._where(lead)
        lo = max([t for t in (since, self.since) if t is not None], default=None)
        if lo is not None:
            where += " AND event_time >= ?"
            params.append(lo)
        if self.until is not None:
            where += " AND event_time <= ?"
            params.append(self.until)
        cur = self.con.execute(
            f"SELECT {EVENT_COLUMNS} FROM events WHERE {where} ORDER BY event_time, event_id", params
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]

    def _pivots(self, events: list[dict[str, Any]]) -> list[tuple[Lead, str, dict[str, Any]]]:
        out: list[tuple[Lead, str, dict[str, Any]]] = []
        for e in events:
            if not e["success"]:
                continue
            name = e["event_name"]
            req = _json(e["request_parameters"]) or {}
            resp = _json(e["response_elements"]) or {}
            if name == "CreateAccessKey":
                key = (resp.get("accessKey") or {}).get("accessKeyId")
                if key:
                    out.append((Lead("access_key", key), f"CreateAccessKey for {req.get('userName', '?')}", e))
            elif name == "CreateUser" and req.get("userName"):
                out.append((Lead("user", req["userName"]), "CreateUser", e))
            elif name in {"CreateLoginProfile", "UpdateLoginProfile"} and req.get("userName"):
                out.append((Lead("console", req["userName"]), name, e))
            elif name in STS_ISSUERS:
                key = (resp.get("credentials") or {}).get("accessKeyId")
                if key:
                    out.append((Lead("access_key", key), f"{name} {req.get('roleArn', '')}".strip(), e))
            elif name.startswith("CreateFunction") and req.get("role") and req.get("functionName"):
                role_name = str(req["role"]).rsplit("/", 1)[-1]
                account = e["recipient_account_id"] or ""
                arn = f"arn:aws:sts::{account}:assumed-role/{role_name}/{req['functionName']}"
                out.append((Lead("principal", arn), f"CreateFunction {req['functionName']} passing {role_name}", e))
        return out

    def run(self, seeds: list[Lead]) -> Investigation:
        inv = Investigation(seeds=[s.label for s in seeds], max_depth=self.max_depth, window=(self.since, self.until))
        queue: list[tuple[Lead, int, str, dict[str, Any] | None, str | None]] = [
            (s, 0, "seed", None, None) for s in seeds
        ]
        visited: set[Lead] = set()
        by_id: dict[str, dict[str, Any]] = {}
        while queue:
            lead, depth, via, via_event, parent = queue.pop(0)
            if lead in visited:
                continue
            visited.add(lead)
            since = via_event["event_time"] if via_event else None
            events = self._events(lead, since)
            lr = LeadResult(lead, depth, via, via_event["event_id"] if via_event else None, parent, since)
            lr.event_count = len(events)
            lr.failed_count = sum(1 for e in events if not e["success"])
            lr.first_seen = min((e["event_time"] for e in events), default=None)
            lr.last_seen = max((e["event_time"] for e in events), default=None)
            for e in events:
                if e["event_id"] not in by_id:
                    e["_lead"] = lead.label
                    by_id[e["event_id"]] = e
            piv: list[tuple[Lead, str, dict[str, Any] | None]]
            if lead.kind == "ip":
                keys = sorted({e["access_key_id"] for e in events if e["access_key_id"]})
                piv = [(Lead("access_key", k), f"used from {lead.value}", None) for k in keys]
            else:
                piv = [(p, how, ev) for p, how, ev in self._pivots(events)]
            for p, how, ev in piv:
                if p in visited or any(q[0] == p for q in queue):
                    continue
                if depth + 1 > self.max_depth:
                    inv.skipped.append({"lead": p.label, "via": how, "reason": f"depth limit {self.max_depth}"})
                    continue
                lr.pivots.append(p.label)
                queue.append((p, depth + 1, how, ev, lead.label))
            inv.leads.append(lr)
        inv.events = sorted(by_id.values(), key=lambda e: (e["event_time"], e["event_id"]))
        ids = set(by_id)
        inv.findings = [f for f in self.all_findings if ids.intersection(f.event_ids)]
        for key in sorted({e["access_key_id"] for e in inv.events if e["access_key_id"]}):
            inv.origins[key] = [
                {
                    k: (_iso(v) if isinstance(v, datetime) else v)
                    for k, v in c.items()
                    if k
                    in {"key_id", "kind", "identity_arn", "issued_by_event", "issued_by", "parent_key", "issued_at"}
                }
                for c in trace_origin(self.con, key).chain
            ]
        return inv


def leads_from_args(access_keys: list[str], principals: list[str], ips: list[str]) -> list[Lead]:
    leads = [Lead("access_key", k.strip()) for k in access_keys if k.strip()]
    for p in principals:
        p = p.strip()
        if not p:
            continue
        if p.lower() == "root" or p.endswith(":root"):
            leads.append(Lead("principal", "root"))
        elif p.startswith("arn:"):
            leads.append(Lead("principal", p))
        else:
            leads.append(Lead("user", p))
    leads += [Lead("ip", i.strip()) for i in ips if i.strip()]
    return leads


def group_events_by_lead(inv: Investigation) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for e in inv.events:
        out[e.get("_lead") or "-"] += 1
    return dict(out)
