"""Render the report dict as HTML, Markdown or JSON."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape


def _env() -> Environment:
    return Environment(
        loader=PackageLoader("trailhound.report", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def html(data: dict[str, Any]) -> str:
    return _env().get_template("report.html.j2").render(d=data)


def _story(lead: dict[str, Any]) -> str:
    kind, via, value = lead["kind"], lead["via"], lead["value"]
    if lead["depth"] == 0:
        return (
            "The key you reported. TrailHound pulls every event it ever produced, from normal use "
            "before the leak to the attacker's first call."
        )
    if kind == "access_key" and via.startswith("CreateAccessKey"):
        user = via.split(" for ", 1)[-1]
        return (
            f"A new access key the attacker created for {user}. It keeps working after the leaked key is "
            "deleted, so it has to be found and removed too."
        )
    if kind == "access_key":
        return f"Temporary credentials issued by {via}. Whatever they did counts as the attacker's work."
    if kind == "user":
        return f"A brand-new IAM user ({value}) the attacker created as a backdoor."
    if kind == "console":
        return f"The attacker gave {value} a console password; this step covers its console sign-ins."
    if kind == "principal":
        return (
            "A Lambda function the attacker created runs with this role, so the role's actions in that "
            "function are the attacker's too."
        )
    return f"Found via {via}."


def landing_data(data: dict[str, Any]) -> dict[str, Any]:
    """The small dataset the landing page needs, taken from a report built with an investigation."""
    inv = data["investigation"]
    timeline = inv["timeline"]
    by_lead: dict[str, Counter[str]] = {}
    for e in timeline:
        by_lead.setdefault(e["lead"], Counter())[e["name"]] += 1
    in_findings = {i for f in inv["findings"] for i in f["event_ids"]}
    first_bad = next((e for e in timeline if e["event_id"] in in_findings), timeline[0] if timeline else None)
    sample = ""
    if first_bad:
        sample = json.dumps(
            {
                "eventTime": first_bad["time"].replace(".000", ""),
                "eventSource": first_bad["source"],
                "eventName": first_bad["name"],
                "awsRegion": first_bad["region"],
                "sourceIPAddress": first_bad["source_ip"],
                "userIdentity": {"arn": first_bad["actor"], "accessKeyId": first_bad["access_key_id"]},
                "errorCode": first_bad["error_code"],
            },
            indent=2,
        )
    leads = []
    for lr in inv["leads"]:
        short = lr["value"] if len(lr["value"]) <= 28 else lr["value"][:12] + "…" + lr["value"][-12:]
        names = {"access_key": "key", "user": "user", "console": "console of", "principal": "role session", "ip": "ip"}
        leads.append(
            {
                "label": f"{names.get(lr['kind'], lr['kind'])} {short}",
                "value": lr["value"],
                "depth": lr["depth"],
                "short_via": "the leaked key" if lr["depth"] == 0 else lr["via"].split(" passing ")[0],
                "story": _story(lr),
                "events": lr["event_count"],
                "denied": lr["failed_count"],
                "first": (lr["first_seen"] or "")[:16].replace("T", " "),
                "actions": [n for n, _ in by_lead.get(lr["lead"], Counter()).most_common(6)],
            }
        )
    s = inv["summary"]
    return {
        "key": inv["seeds"][0].split(" ", 1)[-1] if inv["seeds"] else "",
        "rules": len(data["rules"]),
        "sample": sample,
        "leads": leads,
        "stats": [
            [s["events"], "events traced"],
            [s["failed"], "denied attempts"],
            [s["access_keys"], "access keys"],
            [len(inv["created"]), "things to clean up"],
            [len(s["techniques"]), "ATT&CK techniques"],
        ],
    }


def landing(data: dict[str, Any]) -> str:
    """A plain-language front page for the demo: logs + key ID -> TrailHound -> report."""
    return _env().get_template("landing.html.j2").render(d=data, inv=data["investigation"], landing=landing_data(data))


def to_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, default=str)


def _cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(" --- " for _ in headers) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows]
    return out


def markdown(data: dict[str, Any], max_findings: int = 200) -> str:
    ds, s = data["dataset"], data["summary"]
    lines = [
        f"# {data['title']}",
        "",
        f"_{data['generator']} · generated {data['generated_at']}_",
        "",
        f"Dataset: **{ds['events']:,}** events, {ds['first']} to {ds['last']}, {ds['files']} source files.",
        "",
    ]
    if data.get("note"):
        lines += [f"> {data['note']}", ""]
    lines += ["## Summary", ""]
    lines += _table(["Severity", "Findings"], [[k, v] for k, v in s["by_severity"].items()])
    lines += [""]
    if s["techniques"]:
        lines += [
            "ATT&CK techniques: " + ", ".join(f"[{t['id']}]({t['url']}) {t['name']}" for t in s["techniques"]),
            "",
        ]
    inv = data.get("investigation")
    if inv:
        su = inv["summary"]
        lines += [
            "## Blast radius",
            "",
            f"Seeds: {', '.join('`' + x + '`' for x in inv['seeds'])}. "
            f"{su['events']} events ({su['success']} succeeded, {su['failed']} denied), "
            f"first seen {su['first_seen']}, last seen {su['last_seen']}.",
            "",
            "### Identities followed",
            "",
        ]
        lines += _table(
            ["Depth", "Lead", "How we got here", "Confidence", "Events", "Denied", "First", "Last"],
            [
                [
                    x["depth"],
                    f"`{x['lead']}`",
                    x["via"],
                    x["confidence"],
                    x["event_count"],
                    x["failed_count"],
                    x["first_seen"],
                    x["last_seen"],
                ]
                for x in inv["leads"]
            ],
        )
        lines += ["", "### Actions", ""]
        lines += _table(
            ["Service", "Action", "Total", "Succeeded", "Denied", "First", "Last"],
            [
                [a["event_source"], a["event_name"], a["count"], a["success"], a["denied"], a["first"], a["last"]]
                for a in inv["actions"]
            ],
        )
        lines += ["", "### Resources touched", ""]
        lines += _table(
            ["Type", "Resource", "Actions", "Objects read"],
            [
                [r["type"], f"`{r['name']}`", ", ".join(f"{k}×{v}" for k, v in r["actions"].items()), r["objects_read"]]
                for r in inv["resources"]
            ],
        )
        lines += ["", "### Source IPs", ""]
        lines += _table(
            ["IP", "Events", "Denied", "First", "Last"],
            [[f"`{r['value']}`", r["count"], r["failed"], r["first"], r["last"]] for r in inv["source_ips"]],
        )
        lines += ["", "### Access keys", ""]
        lines += _table(
            ["Key", "Events", "Origin"],
            [
                [
                    f"`{r['value']}`",
                    r["count"],
                    " <- ".join(
                        (o.get("issued_by_event") or "pre-existing")
                        + (f" by {o['issued_by']}" if o.get("issued_by") else "")
                        for o in r["origin"]
                    ),
                ]
                for r in inv["access_keys"]
            ],
        )
        lines += ["", "### Revoke list", "", "Undo all of these, not just the leaked key.", ""]
        lines += _table(
            ["#", "What", "Confidence", "Command"],
            [[i, r["action"], r["confidence"], f"`{r['command']}`"] for i, r in enumerate(inv["revoke"], 1)],
        )
        if inv["correlated"]:
            lines += ["", "### Weak correlation (low confidence, not merged)", ""]
            lines += _table(
                ["Identity", "Shared IP", "Events"],
                [[f"`{c['actor']}`", c["source_ip"], c["events"]] for c in inv["correlated"]],
            )
        lines += [""]
    logging = data.get("logging") or {"tampering": [], "gaps": []}
    lines += ["## Logging gaps", ""]
    if logging["tampering"] or logging["gaps"]:
        lines += [f"- {f['title']} at {f['first_seen']} ({f['group']})" for f in logging["tampering"]]
        lines += [f"- {f['title']}: {f['first_seen']} to {f['last_seen']}" for f in logging["gaps"]]
    else:
        lines += ["No changes to CloudTrail and no unexplained gaps in the loaded logs."]
    lines += [""]
    findings = data["findings"][:max_findings]
    lines += [f"## Findings ({len(data['findings'])})", ""]
    lines += _table(
        ["Severity", "Rule", "Finding", "ATT&CK", "Identity / group", "Events", "First seen"],
        [
            [
                f["severity"],
                f["rule_id"],
                f["title"],
                ", ".join(t["id"] for t in f["techniques"]),
                f"`{f['group']}`",
                f["event_count"],
                f["first_seen"],
            ]
            for f in findings
        ],
    )
    if len(data["findings"]) > max_findings:
        lines += ["", f"_{len(data['findings']) - max_findings} more in the JSON report._"]
    io = data["iocs"]
    lines += ["", "## Indicators of compromise", ""]
    lines += ["- IP: `" + x["value"] + "`" for x in io["ip"]]
    lines += ["- Access key: `" + x["value"] + "`" for x in io["access_key"]]
    lines += ["- Created: " + f"{c['type']} `{c['name']}`" for c in io["created"]]
    lines += ["- User agent: `" + u["value"] + "`" for u in io["user_agent"]]
    lines += ["", "## Containment and remediation checklist", ""]
    phase = None
    for item in data["checklist"]:
        if item["phase"] != phase:
            phase = item["phase"]
            lines += ["", f"**{phase.capitalize()}**", ""]
        lines.append(f"- [ ] {item['text']}")
        if item.get("command"):
            lines.append(f"  `{item['command']}`")
    lines.append("")
    return "\n".join(lines)
