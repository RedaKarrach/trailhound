"""Blast-radius investigation: start from a key, principal or IP and follow the trail.

Pivot rules (applied recursively, breadth-first, with a visited set and a depth limit):

  seed              events whose userIdentity.accessKeyId is the key              confidence high
  temporary creds   AssumeRole / AssumeRoleWithWebIdentity / AssumeRoleWithSAML /
                    GetSessionToken / GetFederationToken called by a tracked key
                    -> responseElements.credentials.accessKeyId (ASIA...), with the
                    role ARN and session name recorded                            high
  new access key    CreateAccessKey -> responseElements.accessKey.accessKeyId     high
  new identity      CreateUser / CreateLoginProfile / UpdateLoginProfile -> that
                    userName, including its later ConsoleLogin events            medium
  function role     CreateFunction* passing a role -> that role's session named
                    after the function (TrailHound addition, see DECISIONS.md)    medium
  privilege change  Attach*/Put*/Delete* policy, UpdateAssumeRolePolicy, policy
                    versions, group membership: recorded as edges, not followed   high
  weak correlation  other identities using the same source IP + user agent within
                    a window of tracked activity: listed, never merged            low

"High" means a direct key match or a logged credential issuance, "medium" an identity
the attacker created, "low" a correlation only. Pivoted leads only include events at or
after the event that created them.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import duckdb

from . import graph
from .detect.engine import Finding
from .identity import trace_origin
from .resources import extract

EVENT_COLUMNS = (
    "event_id, event_time, event_source, event_name, aws_region, source_ip, user_agent, ua_family, "
    "error_code, success, read_only, ui_type, actor, principal, principal_name, access_key_id, "
    "ui_user_name, recipient_account_id, is_aws_source, CAST(request_parameters AS VARCHAR) AS request_parameters, "
    "CAST(response_elements AS VARCHAR) AS response_elements, "
    "CAST(resources AS VARCHAR) AS resources"
)
STS_ISSUERS = {"AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetSessionToken", "GetFederationToken"}
PRIVILEGE_EVENTS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "PutGroupPolicy",
    "DetachUserPolicy",
    "DetachRolePolicy",
    "DetachGroupPolicy",
    "DeleteUserPolicy",
    "DeleteRolePolicy",
    "DeleteGroupPolicy",
    "UpdateAssumeRolePolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "AddUserToGroup",
    "PutUserPermissionsBoundary",
    "PutRolePermissionsBoundary",
    "DeleteUserPermissionsBoundary",
    "DeleteRolePermissionsBoundary",
}
LOGGING_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "PutEventSelectors",
    "PutInsightSelectors",
    "UpdateTrail",
    "DeleteEventDataStore",
    "StopEventDataStoreIngestion",
}
CONFIDENCE_RANK = {"high": 2, "medium": 1, "low": 0}
DEFAULT_MAX_DEPTH = 4
DEFAULT_CORRELATION_WINDOW = timedelta(minutes=30)


@dataclass(frozen=True)
class Lead:
    kind: str  # access_key | user | principal | ip
    value: str

    @property
    def label(self) -> str:
        names = {"access_key": "key", "user": "user", "principal": "principal", "ip": "ip"}
        return f"{names.get(self.kind, self.kind)} {self.value}"


@dataclass
class LeadResult:
    lead: Lead
    depth: int
    via: str
    confidence: str
    via_event_id: str | None = None
    parent: str | None = None
    since: datetime | None = None
    role_arn: str | None = None
    session_name: str | None = None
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
            "confidence": self.confidence,
            "via": self.via,
            "via_event_id": self.via_event_id,
            "parent": self.parent,
            "since": _iso(self.since),
            "role_arn": self.role_arn,
            "session_name": self.session_name,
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


def _is_private(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return False
    a, b = int(parts[0]), int(parts[1])
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or a == 127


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
    correlated: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[Finding] = field(default_factory=list)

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
        return [
            {**a, "errors": dict(a["errors"]), "first": _iso(a["first"]), "last": _iso(a["last"])}
            for a in sorted(agg.values(), key=lambda x: (x["first"], x["event_name"]))
        ]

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
        return [
            {
                **r,
                "actions": dict(r["actions"]),
                "first": _iso(r["first"]),
                "last": _iso(r["last"]),
                "objects_read": objects[r["name"]] if r["type"] == "s3-bucket" else 0,
            }
            for r in sorted(agg.values(), key=lambda x: (x["type"], x["name"]))
        ]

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
        conf = {lr.lead.value: lr.confidence for lr in self.leads if lr.lead.kind == "access_key"}
        for r in rows:
            r["origin"] = self.origins.get(r["value"], [])
            r["confidence"] = conf.get(r["value"], "high")
        return rows

    def privilege_changes(self) -> list[dict[str, Any]]:
        out = []
        for e in self.events:
            if e["event_name"] not in PRIVILEGE_EVENTS or not e["success"]:
                continue
            req = _json(e["request_parameters"]) or {}
            target_kind = "user" if req.get("userName") else "role" if req.get("roleName") else "group"
            target = req.get("userName") or req.get("roleName") or req.get("groupName") or req.get("policyArn")
            out.append(
                {
                    "event": e["event_name"],
                    "event_id": e["event_id"],
                    "time": _iso(e["event_time"]),
                    "by": e["actor"],
                    "by_key": e["access_key_id"],
                    "target_kind": target_kind,
                    "target": target,
                    "policy": req.get("policyArn") or req.get("policyName"),
                    "confidence": "high",
                }
            )
        return out

    def logging_events(self) -> list[dict[str, Any]]:
        return [
            {
                "event": e["event_name"],
                "event_id": e["event_id"],
                "time": _iso(e["event_time"]),
                "by": e["actor"],
                "success": e["success"],
                "trail": (_json(e["request_parameters"]) or {}).get("name")
                or (_json(e["request_parameters"]) or {}).get("trailName"),
            }
            for e in self.events
            if e["event_name"] in LOGGING_EVENTS
        ]

    def created(self) -> list[dict[str, Any]]:
        """Identities, credentials and settings created or changed inside the scope."""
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
            elif name == "UpdateAssumeRolePolicy":
                item = {"type": "trust-policy", "name": req.get("roleName")}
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

    def revoke_list(self) -> list[dict[str, Any]]:
        """Everything that must be undone, not just the original key. Commands use the AWS CLI."""
        items: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def add(
            kind: str, target: str, action: str, command: str, confidence: str, why: str, event_id: str | None = None
        ) -> None:
            if (kind, target) in seen:
                return
            seen.add((kind, target))
            items.append(
                {
                    "kind": kind,
                    "target": target,
                    "action": action,
                    "command": command,
                    "confidence": confidence,
                    "why": why,
                    "event_id": event_id,
                }
            )

        owners = {k["value"]: (k["origin"][0].get("identity_arn") if k["origin"] else None) for k in self.access_keys()}
        # Keys that were created but never used have no events; their owner is in the CreateAccessKey response.
        for c in self.created():
            if c["type"] == "access-key" and c.get("name") and c.get("owner"):
                owners.setdefault(c["name"], f"arn:aws:iam::-:user/{c['owner']}")
        for lr in self.leads:
            lead = lr.lead
            if lead.kind == "access_key" and lead.value.startswith("AKIA"):
                arn = owners.get(lead.value) or ""
                user = arn.rsplit("/", 1)[-1] if ":user/" in arn else "<user>"
                why = "the leaked key" if lr.depth == 0 else lr.via
                add(
                    "access-key",
                    lead.value,
                    f"Deactivate, then delete, access key {lead.value} of {user}",
                    f"aws iam update-access-key --user-name {user} --access-key-id {lead.value} --status Inactive && "
                    f"aws iam delete-access-key --user-name {user} --access-key-id {lead.value}",
                    lr.confidence,
                    why,
                    lr.via_event_id,
                )
            elif lead.kind == "access_key" and lead.value.startswith("ASIA"):
                role = (lr.role_arn or "").rsplit("/", 1)[-1]
                if role:
                    add(
                        "role-sessions",
                        role,
                        f"Revoke every session of role {role} issued so far "
                        f"(session {lr.session_name or '?'} used key {lead.value})",
                        _revoke_role_cmd(role),
                        lr.confidence,
                        lr.via,
                        lr.via_event_id,
                    )
                else:
                    add(
                        "session-token",
                        lead.value,
                        f"Deny temporary credentials {lead.value} (no role: deny the issuing user's older sessions)",
                        "Attach a Deny-all policy with a DateLessThan aws:TokenIssueTime condition to the issuing user",
                        lr.confidence,
                        lr.via,
                        lr.via_event_id,
                    )
            elif lead.kind == "principal" and ":assumed-role/" in lead.value:
                role = lead.value.split(":assumed-role/", 1)[1].split("/", 1)[0]
                add(
                    "role-sessions",
                    role,
                    f"Revoke every session of role {role} issued so far",
                    _revoke_role_cmd(role),
                    lr.confidence,
                    lr.via,
                    lr.via_event_id,
                )
            elif lead.kind == "user" and lr.depth > 0:
                u = lead.value
                if lr.via.startswith("CreateUser"):
                    add(
                        "iam-user",
                        u,
                        f"Delete user {u} created by the attacker (keys, login profile, policies, groups, MFA first)",
                        f"aws iam delete-login-profile --user-name {u}; aws iam list-access-keys "
                        f"--user-name {u}; aws iam list-attached-user-policies --user-name {u}; "
                        f"aws iam delete-user --user-name {u}",
                        lr.confidence,
                        lr.via,
                        lr.via_event_id,
                    )
                else:
                    add(
                        "login-profile",
                        u,
                        f"Remove or reset the console password of {u}",
                        f"aws iam delete-login-profile --user-name {u}",
                        lr.confidence,
                        lr.via,
                        lr.via_event_id,
                    )
        for c in self.created():
            t, n = c["type"], str(c.get("name"))
            if t == "lambda-function":
                add(
                    "lambda-function",
                    n,
                    f"Delete Lambda function {n}",
                    f"aws lambda delete-function --function-name {n}",
                    "high",
                    "created during the incident",
                    c["event_id"],
                )
            elif t == "bucket-policy":
                add(
                    "bucket-policy",
                    n,
                    f"Restore the bucket policy of {n} (or delete it)",
                    f"aws s3api delete-bucket-policy --bucket {n}",
                    "high",
                    "made public",
                    c["event_id"],
                )
            elif t == "public-access-block-removed":
                add(
                    "public-access-block",
                    n,
                    f"Turn S3 Block Public Access back on for {n}",
                    f"aws s3api put-public-access-block --bucket {n} --public-access-block-configuration "
                    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                    "high",
                    "removed during the incident",
                    c["event_id"],
                )
            elif t == "trail-change":
                act = c.get("action")
                cmd = {
                    "StopLogging": f"aws cloudtrail start-logging --name {n}",
                    "DeleteTrail": "aws cloudtrail create-trail ... (recreate it, then start-logging)",
                    "PutEventSelectors": f"aws cloudtrail put-event-selectors --trail-name {n} "
                    "--event-selectors file://previous-selectors.json",
                }.get(str(act), "")
                add(f"trail-{act}", n, f"Undo {act} on {n}", cmd, "high", "logging tampered with", c["event_id"])
            elif t == "mfa-deactivated":
                add(
                    "mfa",
                    n,
                    f"Re-enable MFA for {n} and confirm the change with them",
                    f"aws iam enable-mfa-device --user-name {n} ...",
                    "high",
                    "MFA deactivated",
                    c["event_id"],
                )
        for p in self.privilege_changes():
            cmd = _undo_privilege(p)
            if cmd:
                add(
                    "privilege-change",
                    f"{p['event']} {p['target']} {p['policy'] or ''}".strip(),
                    f"Undo {p['event']} on {p['target_kind']} {p['target']}",
                    cmd,
                    p["confidence"],
                    f"by {p['by']}",
                    p["event_id"],
                )
        order = {
            "access-key": 0,
            "role-sessions": 1,
            "session-token": 1,
            "iam-user": 2,
            "login-profile": 3,
            "privilege-change": 4,
            "lambda-function": 5,
        }
        items.sort(key=lambda i: (order.get(i["kind"], 6), -CONFIDENCE_RANK[i["confidence"]]))
        return items

    def techniques(self) -> list[str]:
        return sorted({t for f in self.findings for t in f.techniques})

    def to_dict(self, max_events: int = 5000) -> dict[str, Any]:
        ok = sum(1 for e in self.events if e["success"])
        revoke = self.revoke_list()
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
                "revoke_items": len(revoke),
                "correlated": len(self.correlated),
                "logging_events": len(self.logging_events()),
                "logging_gaps": len(self.gaps),
            },
            "leads": [lr.to_dict() for lr in self.leads],
            "skipped_leads": self.skipped,
            "correlated": self.correlated,
            "privilege_changes": self.privilege_changes(),
            "revoke": revoke,
            "logging": {"events": self.logging_events(), "gaps": [f.to_dict() for f in self.gaps]},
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


def _revoke_role_cmd(role: str) -> str:
    policy = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*",'
        '"Condition":{"DateLessThan":{"aws:TokenIssueTime":"<now, ISO 8601>"}}}]}'
    )
    return (
        f"aws iam put-role-policy --role-name {role} --policy-name AWSRevokeOlderSessions --policy-document '{policy}'"
    )


def _undo_privilege(p: dict[str, Any]) -> str:
    ev, target, policy = p["event"], p["target"], p["policy"]
    kind = p["target_kind"]
    flag = {"user": "--user-name", "role": "--role-name", "group": "--group-name"}[kind]
    return {
        "AttachUserPolicy": f"aws iam detach-user-policy {flag} {target} --policy-arn {policy}",
        "AttachRolePolicy": f"aws iam detach-role-policy {flag} {target} --policy-arn {policy}",
        "AttachGroupPolicy": f"aws iam detach-group-policy {flag} {target} --policy-arn {policy}",
        "PutUserPolicy": f"aws iam delete-user-policy {flag} {target} --policy-name {policy}",
        "PutRolePolicy": f"aws iam delete-role-policy {flag} {target} --policy-name {policy}",
        "PutGroupPolicy": f"aws iam delete-group-policy {flag} {target} --policy-name {policy}",
        "UpdateAssumeRolePolicy": f"aws iam update-assume-role-policy --role-name {target} "
        "--policy-document file://previous-trust-policy.json  # previous version: IaC or AWS Config history",
        "AddUserToGroup": f"aws iam remove-user-from-group --user-name {target} --group-name <group>",
        "CreatePolicyVersion": "aws iam set-default-policy-version --policy-arn <arn> --version-id <previous>",
        "SetDefaultPolicyVersion": "aws iam set-default-policy-version --policy-arn <arn> --version-id <previous>",
    }.get(ev, "")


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
        correlation_window: timedelta = DEFAULT_CORRELATION_WINDOW,
    ) -> None:
        self.con = con
        self.max_depth = max_depth
        self.since = since
        self.until = until
        self.all_findings = findings or []
        self.correlation_window = correlation_window

    def _where(self, lead: Lead) -> tuple[str, list[Any]]:
        if lead.kind == "access_key":
            return "access_key_id = ?", [lead.value]
        if lead.kind == "user":
            return "ui_type = 'IAMUser' AND ui_user_name = ?", [lead.value]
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

    def _pivots(self, events: list[dict[str, Any]]) -> list[tuple[Lead, str, str, dict[str, Any], dict[str, str]]]:
        """(lead, how, confidence, event, extra) for every identity these events created or were issued."""
        out: list[tuple[Lead, str, str, dict[str, Any], dict[str, str]]] = []
        for e in events:
            if not e["success"]:
                continue
            name = e["event_name"]
            req = _json(e["request_parameters"]) or {}
            resp = _json(e["response_elements"]) or {}
            if name in STS_ISSUERS:
                key = (resp.get("credentials") or {}).get("accessKeyId")
                if key:
                    extra = {"role_arn": req.get("roleArn") or "", "session_name": req.get("roleSessionName") or ""}
                    how = f"{name} {req.get('roleArn', '')}".strip()
                    out.append((Lead("access_key", key), how, "high", e, extra))
            elif name == "CreateAccessKey":
                key = (resp.get("accessKey") or {}).get("accessKeyId")
                if key:
                    out.append(
                        (Lead("access_key", key), f"CreateAccessKey for {req.get('userName', '?')}", "high", e, {})
                    )
            elif name in {"CreateUser", "CreateLoginProfile", "UpdateLoginProfile"} and req.get("userName"):
                out.append((Lead("user", req["userName"]), name, "medium", e, {}))
            elif name.startswith("CreateFunction") and req.get("role") and req.get("functionName"):
                role_name = str(req["role"]).rsplit("/", 1)[-1]
                arn = f"arn:aws:sts::{e['recipient_account_id'] or ''}:assumed-role/{role_name}/{req['functionName']}"
                extra = {"role_arn": str(req["role"]), "session_name": str(req["functionName"])}
                how = f"CreateFunction {req['functionName']} passing {role_name}"
                out.append((Lead("principal", arn), how, "medium", e, extra))
        return out

    def _correlate(self, inv: Investigation) -> list[dict[str, Any]]:
        """Other identities seen with a tracked source IP + user agent within the window. Never merged."""
        tracked_actors = {e["actor"] for e in inv.events}
        tracked_keys = {e["access_key_id"] for e in inv.events if e["access_key_id"]}
        spans: dict[tuple[str, str], list[datetime]] = defaultdict(list)
        for e in inv.events:
            ip = e["source_ip"] or ""
            if not ip or e["is_aws_source"] or _is_private(ip):
                continue
            spans[(ip, e["ua_family"])].append(e["event_time"])
        out: dict[str, dict[str, Any]] = {}
        w = self.correlation_window
        minutes = int(w.total_seconds() // 60)
        for (ip, ua), times in spans.items():
            rows = self.con.execute(
                """SELECT actor, access_key_id, event_time FROM events
                   WHERE source_ip = ? AND ua_family = ? AND event_time BETWEEN ? AND ?""",
                [ip, ua, min(times) - w, max(times) + w],
            ).fetchall()
            for actor, key, t in rows:
                if actor in tracked_actors or (key and key in tracked_keys):
                    continue
                c = out.setdefault(
                    actor,
                    {
                        "actor": actor,
                        "access_keys": set(),
                        "source_ip": ip,
                        "user_agent": ua,
                        "events": 0,
                        "first": t,
                        "last": t,
                        "confidence": "low",
                    },
                )
                if key:
                    c["access_keys"].add(key)
                c["events"] += 1
                c["first"], c["last"] = min(c["first"], t), max(c["last"], t)
        return [
            {
                **c,
                "access_keys": sorted(c["access_keys"]),
                "first": _iso(c["first"]),
                "last": _iso(c["last"]),
                "reason": f"same source IP and user agent within {minutes} min of tracked activity",
            }
            for c in sorted(out.values(), key=lambda x: -x["events"])
        ]

    def run(self, seeds: list[Lead]) -> Investigation:
        inv = Investigation(seeds=[s.label for s in seeds], max_depth=self.max_depth, window=(self.since, self.until))
        queue: list[tuple[Lead, int, str, str, dict[str, Any] | None, str | None, dict[str, str]]] = [
            (s, 0, "seed", "high", None, None, {}) for s in seeds
        ]
        visited: set[Lead] = set()
        by_id: dict[str, dict[str, Any]] = {}
        while queue:
            lead, depth, via, conf, via_event, parent, extra = queue.pop(0)
            if lead in visited:
                continue
            visited.add(lead)
            since = via_event["event_time"] if via_event else None
            events = self._events(lead, since)
            lr = LeadResult(
                lead,
                depth,
                via,
                conf,
                via_event["event_id"] if via_event else None,
                parent,
                since,
                extra.get("role_arn") or None,
                extra.get("session_name") or None,
            )
            lr.event_count = len(events)
            lr.failed_count = sum(1 for e in events if not e["success"])
            lr.first_seen = min((e["event_time"] for e in events), default=None)
            lr.last_seen = max((e["event_time"] for e in events), default=None)
            for e in events:
                if e["event_id"] not in by_id:
                    e["_lead"] = lead.label
                    by_id[e["event_id"]] = e
            if lead.kind == "ip":
                keys = sorted({e["access_key_id"] for e in events if e["access_key_id"]})
                piv: list[tuple[Lead, str, str, dict[str, Any] | None, dict[str, str]]] = [
                    (Lead("access_key", k), f"used from {lead.value}", "medium", None, {}) for k in keys
                ]
            else:
                piv = [(p, how, c, ev, ex) for p, how, c, ev, ex in self._pivots(events)]
            for p, how, c, ev, ex in piv:
                if p in visited or any(q[0] == p for q in queue):
                    continue
                if depth + 1 > self.max_depth:
                    inv.skipped.append({"lead": p.label, "via": how, "reason": f"depth limit {self.max_depth}"})
                    continue
                lr.pivots.append(p.label)
                queue.append((p, depth + 1, how, c, ev, lead.label, ex))
            inv.leads.append(lr)
        inv.events = sorted(by_id.values(), key=lambda e: (e["event_time"], e["event_id"]))
        ids = set(by_id)
        inv.findings = [f for f in self.all_findings if ids.intersection(f.event_ids) and f.rule_id != "TH-GAP"]
        inv.gaps = [f for f in self.all_findings if f.rule_id == "TH-GAP"]
        inv.correlated = self._correlate(inv)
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
