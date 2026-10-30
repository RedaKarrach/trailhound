"""Render the report dict as HTML, Markdown or JSON."""

from __future__ import annotations

import json
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape


def html(data: dict[str, Any]) -> str:
    env = Environment(
        loader=PackageLoader("trailhound.report", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return env.get_template("report.html.j2").render(d=data)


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
            ["Depth", "Lead", "How we got here", "Events", "Denied", "First", "Last"],
            [
                [
                    x["depth"],
                    f"`{x['lead']}`",
                    x["via"],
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
