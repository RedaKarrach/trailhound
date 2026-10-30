"""Assemble everything a report needs into one plain dict, then render it.

The same dict feeds the HTML, Markdown, JSON and STIX outputs, so they always agree.
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter
from datetime import UTC, datetime
from typing import Any

import duckdb

from .. import __version__, attack
from ..detect.engine import Finding
from ..detect.rules import SEVERITIES, SEVERITY_WEIGHT, Rule
from ..investigate import Investigation

_INTERNAL = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128")
]


def _is_public_ip(value: str) -> bool:
    """Routable from the internet. RFC 5737 documentation ranges count as public: the simulator uses them."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not any(ip in net for net in _INTERNAL if net.version == ip.version)


def dataset_stats(con: duckdb.DuckDBPyConnection) -> dict[str, Any]:
    row = con.execute("""SELECT count(*), min(event_time), max(event_time), count(DISTINCT actor),
                                count(DISTINCT src), count(*) FILTER (WHERE NOT success)
                         FROM events""").fetchone()
    assert row is not None
    n, lo, hi, actors, files, failed = row
    return {
        "events": int(n),
        "first": lo.isoformat() + "Z" if lo else None,
        "last": hi.isoformat() + "Z" if hi else None,
        "identities": int(actors),
        "files": int(files),
        "failed": int(failed),
    }


def iocs(findings: list[Finding], inv: dict[str, Any] | None) -> dict[str, list[dict[str, Any]]]:
    """Indicators worth blocking or hunting for elsewhere."""
    ips: Counter[str] = Counter()
    keys: Counter[str] = Counter()
    for f in findings:
        if SEVERITY_WEIGHT[f.severity] < SEVERITY_WEIGHT["medium"]:
            continue
        for ip in f.source_ips:
            if _is_public_ip(ip):
                ips[ip] += f.event_count
        for k in f.access_keys:
            keys[k] += f.event_count
    agents: list[dict[str, Any]] = []
    created: list[dict[str, Any]] = []
    if inv:
        for row in inv["source_ips"]:
            if _is_public_ip(row["value"]):
                ips[row["value"]] += 0
        for row in inv["access_keys"]:
            keys[row["value"]] += 0
        agents = [{"value": u["value"], "count": u["count"]} for u in inv["user_agents"]]
        created = [
            c
            for c in inv["created"]
            if c["type"] in {"iam-user", "access-key", "login-profile", "lambda-function", "inline-policy"}
        ]
        # Keys the attacker minted but never used are still live credentials.
        for c in created:
            if c["type"] == "access-key" and c.get("name"):
                keys[c["name"]] += 0
    return {
        "ip": [{"value": k, "events": v} for k, v in ips.most_common()],
        "access_key": [{"value": k, "events": v} for k, v in keys.most_common()],
        "user_agent": agents,
        "created": created,
    }


def checklist(findings: list[Finding], rules: dict[str, Rule], inv: dict[str, Any] | None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []

    def add(phase: str, text: str, command: str | None = None) -> None:
        if not any(i["text"] == text for i in items):
            items.append({"phase": phase, "text": text, "command": command})

    created = inv["created"] if inv else []
    keys = inv["access_keys"] if inv else []
    for k in keys:
        owner = next((c for c in created if c.get("type") == "access-key" and c.get("name") == k["value"]), None)
        if k["value"].startswith("AKIA"):
            user = (owner or {}).get("owner")
            ident = next((o.get("identity_arn") for o in k.get("origin", [])[:1]), "") or ""
            user = user or (ident.rsplit("/", 1)[-1] if ":user/" in ident else "<user>")
            add(
                "contain",
                f"Deactivate access key {k['value']} (user {user}).",
                f"aws iam update-access-key --user-name {user} --access-key-id {k['value']} --status Inactive",
            )
    for c in created:
        if c["type"] == "iam-user":
            add(
                "contain",
                f"Remove attacker-created IAM user {c['name']}: login profile, keys, policies, then the user.",
                f"aws iam delete-login-profile --user-name {c['name']}; aws iam list-access-keys --user-name "
                f"{c['name']}; aws iam delete-user --user-name {c['name']}",
            )
        elif c["type"] == "lambda-function":
            add(
                "contain",
                f"Delete Lambda function {c['name']} created during the incident.",
                f"aws lambda delete-function --function-name {c['name']}",
            )
        elif c["type"] == "policy-attachment":
            target = c.get("target")
            add(
                "contain",
                f"Detach {c['name']} from {target}.",
                f"aws iam detach-user-policy --user-name {target} --policy-arn {c['name']}",
            )
        elif c["type"] == "inline-policy":
            add(
                "contain",
                f"Delete inline policy {c['name']} from {c.get('target')}.",
                f"aws iam delete-user-policy --user-name {c.get('target')} --policy-name {c['name']}",
            )
        elif c["type"] == "login-profile":
            add(
                "contain",
                f"Remove the console password of {c['name']} unless its owner needs one.",
                f"aws iam delete-login-profile --user-name {c['name']}",
            )
    roles = sorted(
        {
            i["value"].split(":assumed-role/", 1)[1].split("/", 1)[0]
            for i in (inv["identities"] if inv else [])
            if ":assumed-role/" in i["value"]
        }
    )
    for r in roles:
        add("contain", f"Revoke active sessions of role {r} (IAM console > Roles > {r} > Revoke active sessions).")
    fired = {f.rule_id for f in findings}
    for rid in sorted(fired):
        rule = rules.get(rid)
        if rule is None:
            continue
        for line in rule.remediation:
            phase = "eradicate" if rule.severity in {"high", "critical"} else "review"
            add(phase, f"{line} ({rid})")
    add(
        "recover",
        "Check every region for resources that are still running and billing (keyleak sweep --since <first seen>).",
    )
    add("recover", "Rotate every secret, password and key the attacker could read.")
    add("lessons", "Replace long-term access keys for CI and services with roles (OIDC for CI, instance/task roles).")
    add(
        "lessons",
        "Use an organization trail in a separate log-archive account and an SCP that denies StopLogging/DeleteTrail.",
    )
    add("lessons", "Enable GuardDuty in every region and route its findings to someone who reads them.")
    order = {"contain": 0, "eradicate": 1, "review": 2, "recover": 3, "lessons": 4}
    items.sort(key=lambda i: order[i["phase"]])
    return items


def timeline_items(findings: list[Finding], inv: dict[str, Any] | None) -> dict[str, Any]:
    if inv:
        events = inv["timeline"]
        groups = sorted({e["lead"] or "-" for e in events})
        return {
            "groups": groups,
            "events": events,
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "start": f.first_seen.isoformat() + "Z",
                    "end": f.last_seen.isoformat() + "Z",
                }
                for f in findings
            ],
        }
    return {
        "groups": [],
        "events": [],
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "start": f.first_seen.isoformat() + "Z",
                "end": f.last_seen.isoformat() + "Z",
                "group": f.actors[0] if f.actors else f.group,
            }
            for f in findings
        ],
    }


def build(
    con: duckdb.DuckDBPyConnection,
    findings: list[Finding],
    rules: list[Rule],
    inv: Investigation | None = None,
    *,
    title: str = "TrailHound investigation report",
    note: str | None = None,
) -> dict[str, Any]:
    inv_d = inv.to_dict() if inv else None
    scoped = inv.findings if inv else findings
    by_rule = {r.id: r for r in rules}
    sev = Counter(f.severity for f in findings)
    actor_score: Counter[str] = Counter()
    for f in findings:
        for a in f.actors:
            actor_score[a] += SEVERITY_WEIGHT[f.severity]
    tactic_counts: Counter[str] = Counter()
    for f in scoped:
        for t in f.tactics:
            tactic_counts[t] += 1
    techniques = sorted({t for f in scoped for t in f.techniques})
    killchain = []
    for tactic in attack.TACTIC_ORDER:
        hits = [f for f in scoped if tactic in f.tactics]
        techs = sorted({t for f in hits for t in f.techniques if tactic in attack.tactics(t)})
        killchain.append(
            {
                "tactic": tactic,
                "count": len(hits),
                "techniques": techs,
                "first_seen": min(f.first_seen for f in hits).isoformat() + "Z" if hits else None,
                "worst": max((f.severity for f in hits), key=SEVERITIES.index) if hits else None,
            }
        )
    worst = max((f.severity for f in scoped), key=SEVERITIES.index, default=None)
    verdict = {
        "critical": "Likely compromise",
        "high": "Likely compromise",
        "medium": "Suspicious activity",
        "low": "Weak signals only",
        "info": "Weak signals only",
    }.get(worst or "", "No findings")
    seeds = inv.seeds if inv else []
    case_id = (
        "TH-"
        + hashlib.sha1(("|".join(seeds) + str(con.execute("SELECT min(event_time) FROM events").fetchone())).encode())
        .hexdigest()[:6]
        .upper()
    )
    return {
        "title": title,
        "case_id": case_id,
        "verdict": verdict,
        "worst_severity": worst,
        "note": note,
        "generator": f"TrailHound {__version__}",
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "dataset": dataset_stats(con),
        "summary": {
            "findings": len(findings),
            "findings_in_scope": len(scoped),
            "by_severity": {s: sev.get(s, 0) for s in reversed(SEVERITIES)},
            "top_identities": [{"actor": a, "score": s} for a, s in actor_score.most_common(8)],
            "tactics": [{"tactic": t, "count": tactic_counts[t]} for t in attack.TACTIC_ORDER if tactic_counts[t]],
            "killchain": killchain,
            "techniques": [{"id": t, "name": attack.name(t), "url": attack.url(t)} for t in techniques],
        },
        "findings": [f.to_dict() for f in findings],
        "investigation": inv_d,
        "iocs": iocs(scoped, inv_d),
        "checklist": checklist(scoped, by_rule, inv_d),
        "timeline": timeline_items(scoped, inv_d),
        "rules": {
            r.id: {"title": r.title, "references": r.references, "false_positives": r.false_positives} for r in rules
        },
    }
