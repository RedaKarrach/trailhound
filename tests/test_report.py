from __future__ import annotations

import json
import re

import stix2

from trailhound.investigate import Investigator, Lead
from trailhound.report import build
from trailhound.report import render as rr
from trailhound.report import stix as st

from .conftest import Case


def _data(case: Case, with_inv: bool = True) -> dict:
    inv = None
    if with_inv:
        key = case.scenario("leaked-iam-user-key")["access_keys"][0]
        inv = Investigator(case.con, findings=case.findings).run([Lead("access_key", key)])
    return build(case.con, case.findings, case.rules, inv, title="Test report", note="synthetic")


def test_report_data(case: Case) -> None:
    d = _data(case)
    assert d["verdict"] == "Likely compromise" and re.fullmatch(r"TH-[0-9A-F]{6}", d["case_id"])
    kc = {k["tactic"]: k for k in d["summary"]["killchain"]}
    assert kc["defense-evasion"]["count"] and "T1562.008" in kc["defense-evasion"]["techniques"]
    assert not kc["lateral-movement"]["count"]
    s = case.scenario("leaked-iam-user-key")
    ips = {i["value"] for i in d["iocs"]["ip"]}
    assert {"203.0.113.66", "203.0.113.67"} <= ips
    keys = {i["value"] for i in d["iocs"]["access_key"]}
    assert set(s["access_keys"]) <= keys
    texts = " ".join(i["text"] for i in d["checklist"])
    assert "backup-svc-2" in texts and "sys-maintenance-update" in texts and "Revoke every session" in texts
    phases = [i["phase"] for i in d["checklist"]]
    assert phases == sorted(phases, key=["revoke", "eradicate", "review", "recover", "lessons"].index)


def test_html_is_self_contained_and_escaped(case: Case) -> None:
    html = rr.html(_data(case))
    for anchor in ("summary", "killchain", "timeline-sec", "graph-sec", "findings", "scope", "iocs", "checklist"):
        assert f'id="{anchor}"' in html
    m = re.search(r'<script type="application/json" id="th-data">(.*?)</script>', html, re.S)
    assert m
    data = json.loads(m.group(1))
    assert data["investigation"]["graph"]["nodes"]
    assert "cdnjs.cloudflare.com/ajax/libs/cytoscape/3.30.2/cytoscape.min.js" in html
    assert "</script><script>" not in m.group(1)


def test_html_without_investigation(case: Case) -> None:
    html = rr.html(_data(case, with_inv=False))
    assert 'id="scope"' not in html and "Account-wide detection" in html


def test_markdown(case: Case) -> None:
    md = rr.markdown(_data(case), max_findings=5)
    assert md.startswith("# Test report")
    for h in (
        "## Summary",
        "## Blast radius",
        "## Findings",
        "## Indicators of compromise",
        "## Containment and remediation checklist",
    ):
        assert h in md
    assert "more in the JSON report" in md and "- [ ] " in md


def test_json(case: Case) -> None:
    d = json.loads(rr.to_json(_data(case)))
    assert d["investigation"]["summary"]["events"] > 200


def test_stix_bundle_validates(case: Case) -> None:
    data = _data(case)
    bundle = st.bundle(data)
    parsed = stix2.parse(json.dumps(bundle), allow_custom=False)
    types = {o["type"] for o in bundle["objects"]}
    assert {
        "identity",
        "attack-pattern",
        "indicator",
        "observed-data",
        "relationship",
        "report",
        "ipv4-addr",
        "user-account",
    } <= types
    assert len(parsed.objects) == len(bundle["objects"])
    assert st.bundle(data)["id"] == bundle["id"]  # deterministic ids
    assert json.loads(st.dumps(data))["type"] == "bundle"


def test_json_contract_matches_docs(case: Case) -> None:
    """The fields promised in docs/JSON_OUTPUT.md (schema 1.0) are all there."""
    d = json.loads(rr.to_json(_data(case)))
    assert d["schema_version"] == "1.0"
    top = {
        "title",
        "case_id",
        "verdict",
        "worst_severity",
        "generator",
        "generated_at",
        "dataset",
        "summary",
        "findings",
        "investigation",
        "iocs",
        "checklist",
        "logging",
        "timeline",
        "rules",
        "note",
    }
    assert top <= d.keys()
    inv = d["investigation"]
    assert {
        "kind",
        "seeds",
        "summary",
        "leads",
        "skipped_leads",
        "correlated",
        "privilege_changes",
        "revoke",
        "logging",
        "actions",
        "resources",
        "source_ips",
        "user_agents",
        "identities",
        "access_keys",
        "created",
        "findings",
        "graph",
        "timeline",
        "timeline_truncated",
    } <= inv.keys()
    lead = inv["leads"][0]
    assert {
        "lead",
        "kind",
        "value",
        "depth",
        "parent",
        "via",
        "via_event_id",
        "confidence",
        "role_arn",
        "session_name",
        "since",
        "event_count",
        "failed_count",
        "first_seen",
        "last_seen",
        "pivots",
    } <= lead.keys()
    item = inv["revoke"][0]
    assert {"kind", "target", "action", "command", "confidence", "why", "event_id"} <= item.keys()
    f = d["findings"][0]
    assert {
        "id",
        "rule_id",
        "title",
        "severity",
        "techniques",
        "tactics",
        "group",
        "first_seen",
        "last_seen",
        "event_count",
        "failed_count",
        "actors",
        "source_ips",
        "access_keys",
        "event_ids",
        "description",
        "source",
    } <= f.keys()
    assert all(t.endswith("Z") for t in (f["first_seen"], f["last_seen"], d["generated_at"]))
