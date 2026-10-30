"""Optional STIX 2.1 bundle: indicators, observed data, ATT&CK attack patterns and a report.

Built by hand (no stix2 dependency at runtime). IDs are UUIDv5 so the same input gives
the same bundle. Access key IDs are modelled as user-account objects with
account_type "aws-access-key" (account_type is an open vocabulary).
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from .. import attack

NAMESPACE = uuid.UUID("6f3c2b8e-6a51-4c9e-9a7f-7f6d3e1b2a10")


def _id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, kind + '|' + '|'.join(parts))}"


def _ts(value: str | None, fallback: str) -> str:
    v = value or fallback
    if v.endswith("Z") and "." not in v:
        v = v[:-1] + ".000Z"
    return v


def bundle(data: dict[str, Any]) -> dict[str, Any]:
    now = _ts(data["generated_at"], data["generated_at"])
    producer = {
        "type": "identity",
        "spec_version": "2.1",
        "id": _id("identity", "trailhound"),
        "created": now,
        "modified": now,
        "name": "TrailHound",
        "identity_class": "system",
    }
    objects: list[dict[str, Any]] = [producer]
    common = {"spec_version": "2.1", "created": now, "modified": now, "created_by_ref": producer["id"]}

    patterns: dict[str, str] = {}
    for t in data["summary"]["techniques"]:
        ap = {
            "type": "attack-pattern",
            "id": _id("attack-pattern", t["id"]),
            **common,
            "name": t["name"],
            "external_references": [{"source_name": "mitre-attack", "external_id": t["id"], "url": t["url"]}],
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": p} for p in attack.tactics(t["id"])
            ],
        }
        patterns[t["id"]] = ap["id"]
        objects.append(ap)

    findings = data["findings"]
    if data.get("investigation"):
        scope = {f["id"] for f in data["investigation"]["findings"]}
        findings = [f for f in findings if f["id"] in scope]

    def related(kind: str, value: str) -> tuple[list[str], str | None, str | None]:
        techs: set[str] = set()
        first = last = None
        for f in findings:
            vals = f["source_ips"] if kind == "ip" else f["access_keys"]
            if value in vals:
                techs.update(t["id"] for t in f["techniques"])
                first = min(filter(None, [first, f["first_seen"]]))
                last = max(filter(None, [last, f["last_seen"]]))
        return sorted(techs), first, last

    for kind, items in (("ip", data["iocs"]["ip"]), ("key", data["iocs"]["access_key"])):
        for item in items:
            value = item["value"]
            techs, first, last = related(kind, value)
            if kind == "ip":
                sco_type = "ipv6-addr" if ":" in value else "ipv4-addr"
                sco = {"type": sco_type, "spec_version": "2.1", "id": _id(sco_type, value), "value": value}
                pattern = f"[{sco_type}:value = '{value}']"
                name = f"IP address seen in AWS attack activity: {value}"
            else:
                sco = {
                    "type": "user-account",
                    "spec_version": "2.1",
                    "id": _id("user-account", value),
                    "user_id": value,
                    "account_type": "aws-access-key",
                }
                pattern = f"[user-account:user_id = '{value}']"
                name = f"AWS access key used or created by the attacker: {value}"
            objects.append(sco)
            first_ts = _ts(first, now)
            ind = {
                "type": "indicator",
                "id": _id("indicator", kind, value),
                **common,
                "name": name,
                "indicator_types": ["compromised" if kind == "key" else "malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": first_ts,
            }
            objects.append(ind)
            objects.append(
                {
                    "type": "observed-data",
                    "id": _id("observed-data", kind, value),
                    **common,
                    "first_observed": first_ts,
                    "last_observed": _ts(last, first_ts),
                    "number_observed": max(1, int(item.get("events") or 1)),
                    "object_refs": [sco["id"]],
                }
            )
            for t in techs:
                if t in patterns:
                    objects.append(
                        {
                            "type": "relationship",
                            "id": _id("relationship", str(ind["id"]), patterns[t]),
                            **common,
                            "relationship_type": "indicates",
                            "source_ref": ind["id"],
                            "target_ref": patterns[t],
                        }
                    )

    report = {
        "type": "report",
        "id": _id("report", data["title"], data["dataset"]["first"] or ""),
        **common,
        "name": data["title"],
        "description": data.get("note") or "TrailHound CloudTrail investigation",
        "report_types": ["attack-pattern", "indicator", "observed-data"],
        "published": now,
        "object_refs": [o["id"] for o in objects if o["id"] != producer["id"]] or [producer["id"]],
    }
    objects.append(report)
    return {"type": "bundle", "id": _id("bundle", report["id"], now), "objects": objects}


def dumps(data: dict[str, Any]) -> str:
    return json.dumps(bundle(data), indent=2)
