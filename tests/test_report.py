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
    assert "backup-svc-2" in texts and "sys-maintenance-update" in texts and "Revoke active sessions" in texts
    phases = [i["phase"] for i in d["checklist"]]
    assert phases == sorted(phases, key=["contain", "eradicate", "review", "recover", "lessons"].index)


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
