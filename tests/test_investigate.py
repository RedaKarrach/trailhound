from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from trailhound import keyleak
from trailhound.investigate import Investigator, Lead, group_events_by_lead, leads_from_args
from trailhound.resources import extract

from .conftest import Case


def keyleak_investigate_doc(case: Case) -> dict[str, Any]:
    """A document with exactly the shape of keyleak's Investigation.to_dict() (keyleak 0.1.0)."""
    s = case.scenario("leaked-iam-user-key")
    leaked, alice_key = s["access_keys"][0], s["access_keys"][1]
    return {
        "kind": "investigate",
        "root": {"kind": "AccessKeyId", "value": leaked},
        "started_at": "2026-10-12T09:00:00+00:00",
        "window_start": "2026-07-14T09:00:00+00:00",
        "window_end": "2026-10-12T09:00:00+00:00",
        "lookback_days": 90,
        "regions": ["us-east-1", "eu-west-1"],
        "home_regions": ["eu-west-1"],
        "known_ips": [],
        "max_depth": 1,
        "pivot_enabled": True,
        "verdict": "suspicious",
        "caller": {"Arn": "arn:aws:iam::111122223333:user/responder"},
        "notes": [],
        "reports": [
            {
                "identity": {"kind": "AccessKeyId", "value": leaked},
                "depth": 0,
                "discovered_via": "the key you reported",
                "user_name": "svc-legacy-deploy",
                "events": [],
                "flags": [],
                "verdict": "suspicious",
                "pivots": [],
            },
            {
                "identity": {"kind": "AccessKeyId", "value": alice_key},
                "depth": 1,
                "discovered_via": f"CreateAccessKey by key {leaked}",
                "events": [],
                "flags": [],
                "pivots": [],
            },
        ],
        "skipped_pivots": [
            {
                "identity": "user backup-svc-2",
                "found_via": "CreateUser by key " + alice_key,
                "reason": "depth limit 1 reached (raise --max-depth to follow it)",
            }
        ],
        "timeline": [],
        "flags": [],
        "suspect_ips": ["203.0.113.66"],
        "source_ips": {"203.0.113.66": 40},
        "user_agents": {},
        "regions_with_activity": ["us-east-1"],
        "first_flag_time": "2026-10-08T02:13:25+00:00",
    }


def test_access_key_blast_radius(case: Case) -> None:
    s = case.scenario("leaked-iam-user-key")
    inv = Investigator(case.con, findings=case.findings).run([Lead("access_key", s["access_keys"][0])])
    labels = {lr.lead.label: lr for lr in inv.leads}
    # The pivot chain: leaked key -> key minted for alice -> backdoor user and both its keys, and the Lambda role.
    for key in s["access_keys"]:
        assert f"key {key}" in labels
    assert "user backup-svc-2" in labels and labels["user backup-svc-2"].depth == 2
    assert any(lbl.startswith("principal arn:aws:sts::") and "sys-maintenance-update" in lbl for lbl in labels)
    ids = {e["event_id"] for e in inv.events}
    attack = set(s["event_ids"])
    missed = attack - ids
    # Only the Lambda service's own AssumeRole (made by lambda.amazonaws.com, not the attacker) is outside.
    assert len(missed) == 1
    assert {f.rule_id for f in inv.findings} >= {"TH-020", "TH-022", "TH-040"}
    d = inv.to_dict()
    assert d["summary"]["failed"] == sum(1 for e in inv.events if not e["success"]) > 0
    created = {(c["type"], c["name"]) for c in d["created"]}
    assert ("iam-user", "backup-svc-2") in created and ("lambda-function", "sys-maintenance-update") in created
    finance = next(r for r in d["resources"] if r["name"] == "acme-finance-reports")
    assert finance["objects_read"] >= 140
    origins = {k["value"]: k["origin"] for k in d["access_keys"]}
    backdoor_key = s["access_keys"][2]
    chain = [o["key_id"] for o in origins[backdoor_key]]
    assert chain == [backdoor_key, s["access_keys"][1], s["access_keys"][0]]
    kinds = {e["data"]["kind"] for e in d["graph"]["edges"]}
    assert {"pivot", "action", "used-from", "belongs-to"} <= kinds
    assert sum(group_events_by_lead(inv).values()) == len(inv.events)


def test_depth_limit_records_skipped_leads(case: Case) -> None:
    s = case.scenario("leaked-iam-user-key")
    inv = Investigator(case.con, max_depth=1).run([Lead("access_key", s["access_keys"][0])])
    assert max(lr.depth for lr in inv.leads) == 1
    assert any(x["lead"] == "user backup-svc-2" for x in inv.skipped)


def test_ip_mode_finds_the_keys_used_from_it(case: Case) -> None:
    inv = Investigator(case.con, findings=case.findings).run([Lead("ip", "203.0.113.67")])
    keys = {lr.lead.value for lr in inv.leads if lr.lead.kind == "access_key"}
    s = case.scenario("leaked-iam-user-key")
    assert s["access_keys"][2] in keys


def test_principal_root(case: Case) -> None:
    s = case.scenario("root-console-login-no-mfa")
    inv = Investigator(case.con).run(leads_from_args([], ["root"], []))
    ids = {e["event_id"] for e in inv.events}
    assert set(s["event_ids"]) <= ids
    assert any(lr.lead.value == "support-temp" for lr in inv.leads)


def test_principal_by_arn_and_window(case: Case) -> None:
    s = case.scenario("ec2-imds-credential-theft")
    arn = s["compromised"][0]
    inv = Investigator(case.con, since=None).run(leads_from_args([], [arn], []))
    assert set(s["event_ids"]) <= {e["event_id"] for e in inv.events}
    from datetime import datetime

    narrow = Investigator(case.con, since=datetime(2026, 10, 9, 14, 0), until=datetime(2026, 10, 9, 15, 0)).run(
        leads_from_args([], [arn], [])
    )
    assert 0 < len(narrow.events) < len(inv.events)


def test_leads_from_args() -> None:
    leads = leads_from_args(["AKIA1", " "], ["alice", "arn:aws:iam::1:role/x", "arn:aws:iam::1:root", ""], ["1.2.3.4"])
    assert [ld.kind for ld in leads] == ["access_key", "user", "principal", "principal", "ip"]
    assert leads[3].value == "root"


def test_unknown_lead_kind(case: Case) -> None:
    with pytest.raises(ValueError):
        Investigator(case.con).run([Lead("galaxy", "x")])


def test_keyleak_investigate_handoff(case: Case, tmp_path: Path) -> None:
    doc = keyleak_investigate_doc(case)
    f = tmp_path / "last_investigate.json"
    f.write_text(json.dumps(doc), encoding="utf-8")
    h = keyleak.load(f)
    s = case.scenario("leaked-iam-user-key")
    assert h.kind == "investigate" and h.verdict == "suspicious"
    assert Lead("access_key", s["access_keys"][0]) in h.leads
    assert Lead("user", "backup-svc-2") in h.leads  # keyleak stopped at its depth limit; TrailHound continues
    assert Lead("ip", "203.0.113.66") in h.leads
    assert h.window_start is not None and h.first_flag_time is not None
    inv = Investigator(case.con).run(h.leads)
    assert len(set(s["event_ids"]) - {e["event_id"] for e in inv.events}) <= 1
    no_ips = keyleak.from_dict(doc, include_ips=False)
    assert all(ld.kind != "ip" for ld in no_ips.leads)


def test_keyleak_sweep_handoff() -> None:
    doc = {
        "kind": "sweep",
        "started_at": "2026-10-17T12:00:00+00:00",
        "since": "2026-10-14T00:00:00+00:00",
        "regions": ["us-east-1"],
        "errors": {},
        "notes": [],
        "counts": {},
        "resources": [
            {
                "kind": "IAM user",
                "region": "global",
                "resource_id": "backup-svc",
                "created": None,
                "concern": "high",
                "detail": "",
            },
            {
                "kind": "IAM access key",
                "region": "global",
                "resource_id": "AKIAATTACKER00000001",
                "created": None,
                "concern": "high",
                "detail": "",
            },
            {
                "kind": "EC2 instance",
                "region": "ap-southeast-1",
                "resource_id": "i-1",
                "created": None,
                "concern": "high",
                "detail": "",
            },
            {"kind": "IAM user", "region": "global"},
        ],
    }
    h = keyleak.from_dict(doc)
    assert h.leads == [Lead("user", "backup-svc"), Lead("access_key", "AKIAATTACKER00000001")]


@pytest.mark.parametrize(
    "doc", [{"kind": "report"}, {"kind": "investigate", "root": {}}, {"kind": "sweep", "resources": []}]
)
def test_keyleak_bad_documents(doc: dict[str, Any]) -> None:
    with pytest.raises(keyleak.KeyleakFormatError):
        keyleak.from_dict(doc)


def test_keyleak_unreadable(tmp_path: Path) -> None:
    (tmp_path / "x.json").write_text("[1]", encoding="utf-8")
    with pytest.raises(keyleak.KeyleakFormatError):
        keyleak.load(tmp_path / "x.json")
    with pytest.raises(keyleak.KeyleakFormatError):
        keyleak.load(tmp_path / "missing.json")


def test_resource_extraction() -> None:
    got = extract(
        "s3.amazonaws.com", '{"bucketName": "b", "key": "k"}', '[{"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::b"}]'
    )
    assert got == [("s3-bucket", "b")]
    got = extract("ec2.amazonaws.com", {"instancesSet": {"items": [{"instanceId": "i-1"}]}, "groupId": "sg-1"}, None)
    assert ("ec2-instance", "i-1") in got and ("security-group", "sg-1") in got
    assert extract("sts.amazonaws.com", {"roleArn": "arn:aws:iam::1:role/R"}, "not json") == [("iam-role", "R")]
    assert extract(None, "not json", [1, {"type": "AWS::KMS::Key", "ARN": "arn:aws:kms:r:1:key/k"}]) == [
        ("kms-key", "arn:aws:kms:r:1:key/k")
    ]


SEEDS = {
    "leaked-iam-user-key": lambda s: [Lead("access_key", s["access_keys"][0])],
    "root-console-login-no-mfa": lambda s: leads_from_args([], ["root"], []),
    "ec2-imds-credential-theft": lambda s: leads_from_args([], [s["compromised"][0]], []),
}


@pytest.mark.parametrize("sid", sorted(SEEDS))
def test_pivot_finds_every_attacker_created_key_user_and_session(case: Case, sid: str) -> None:
    s = case.scenario(sid)
    inv = Investigator(case.con, findings=case.findings).run(SEEDS[sid](s))
    leads = {(lr.lead.kind, lr.lead.value): lr for lr in inv.leads}
    for key in s["created_access_keys"]:
        assert leads[("access_key", key)].confidence == "high", key  # logged credential issuance
    for user in s["created_users"]:
        assert leads[("user", user)].confidence == "medium", user  # attacker-created identity
    for rs in s["role_sessions"]:
        if ("access_key", rs["access_key"]) in leads:
            lr = leads[("access_key", rs["access_key"])]
            assert lr.confidence == "high" and lr.role_arn == rs["role"] and lr.session_name == rs["session"]
        else:
            assert leads[("principal", rs["arn"])].confidence == "medium"
    d = inv.to_dict()
    assert set(s["privilege_changes"]) <= {p["event_id"] for p in d["privilege_changes"]}
    targets = " ".join(r["target"] + " " + r["action"] for r in d["revoke"])
    for key in s["created_access_keys"]:
        assert key in targets
    for user in s["created_users"]:
        assert user in targets
    for rs in s["role_sessions"]:
        assert rs["role"].rsplit("/", 1)[-1] in targets
    assert all(r["confidence"] in {"high", "medium", "low"} and r["command"] for r in d["revoke"])


def test_leaked_key_revoke_list_covers_more_than_the_key(case: Case) -> None:
    s = case.scenario("leaked-iam-user-key")
    inv = Investigator(case.con, findings=case.findings).run([Lead("access_key", s["access_keys"][0])])
    revoke = inv.revoke_list()
    kinds = {r["kind"] for r in revoke}
    assert {
        "access-key",
        "role-sessions",
        "iam-user",
        "privilege-change",
        "lambda-function",
        "bucket-policy",
        "trail-StopLogging",
    } <= kinds
    assert revoke[0]["target"] == "AKIAIOSFODNN7EXAMPLE" or any(r["target"] == "AKIAIOSFODNN7EXAMPLE" for r in revoke)
    trust = next(r for r in revoke if "UpdateAssumeRolePolicy" in r["target"])
    assert "update-assume-role-policy" in trust["command"]
    logging = inv.to_dict()["logging"]["events"]
    assert {e["event"] for e in logging} == {"StopLogging", "DeleteTrail", "PutEventSelectors"}


def test_weak_correlation_is_low_confidence_and_never_merged(case: Case) -> None:
    s = case.scenario("leaked-iam-user-key")
    alice_key = s["created_access_keys"][0]
    inv = Investigator(case.con, max_depth=0).run([Lead("access_key", s["access_keys"][0])])
    assert all(e["access_key_id"] != alice_key for e in inv.events)  # not merged
    corr = {c["actor"]: c for c in inv.correlated}
    alice = corr["arn:aws:iam::111122223333:user/alice"]
    assert alice["confidence"] == "low" and alice_key in alice["access_keys"] and alice["source_ip"] == "203.0.113.66"
    edges = inv.to_dict()["graph"]["edges"]
    assert any(e["data"]["kind"] == "correlated" and e["data"]["confidence"] == "low" for e in edges)


def test_graph_edges_carry_confidence(case: Case) -> None:
    s = case.scenario("leaked-iam-user-key")
    g = Investigator(case.con).run([Lead("access_key", s["access_keys"][0])]).to_dict()["graph"]
    conf = {e["data"]["kind"]: set() for e in g["edges"]}
    for e in g["edges"]:
        conf[e["data"]["kind"]].add(e["data"]["confidence"])
    assert conf["pivot"] == {"high", "medium"}
    assert conf["privilege"] == {"high"}
