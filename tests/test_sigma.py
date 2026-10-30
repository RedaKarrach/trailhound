"""Sigma translator: the common subset translates and matches; the rest is refused loudly."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from trailhound.detect.compiler import UnsupportedFeature, compile_detection, field_sql
from trailhound.detect.engine import run_rules
from trailhound.detect.rules import RuleError, load_rules, load_sigma, rule_from_dict, sigma_from_dict

from .conftest import FIXTURES, Case

SIGMA_DIR = FIXTURES / "sigma"


def sigma(detection: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "title": "t",
        "id": "00000000-0000-0000-0000-000000000001",
        "logsource": {"product": "aws", "service": "cloudtrail"},
        "detection": detection,
        "level": "high",
        **extra,
    }


def count(case: Case, detection: dict[str, Any]) -> int:
    row = case.con.execute(f"SELECT count(*) FROM events WHERE {compile_detection(detection)}").fetchone()
    assert row is not None
    return int(row[0])


def test_fixture_rules_translate_and_fire(case: Case) -> None:
    rep = load_sigma([SIGMA_DIR])
    loaded = {r.title: r for r in rep.loaded}
    skipped = {Path(p).name: why for p, why in rep.skipped}
    assert set(loaded) == {
        "AWS CloudTrail Stopped Or Deleted",
        "AWS Root Console Login Without MFA",
        "AWS IAM Access Key Created For Another User Via Wildcard",
        "AWS Recon With Pentest User Agent",
    }
    assert "unsupported_aggregation.yml" in skipped and "aggregation" in skipped["unsupported_aggregation.yml"]
    assert "unsupported_base64.yml" in skipped and "base64" in skipped["unsupported_base64.yml"]
    assert "not_cloudtrail.yml" in skipped and "logsource" in skipped["not_cloudtrail.yml"]
    run = run_rules(case.con, rep.loaded, store=False)
    fired = {f.title for f in run.findings}
    assert fired == set(loaded)
    stopped = next(r for r in rep.loaded if r.title.startswith("AWS CloudTrail"))
    assert stopped.attack == ["T1562.008"] and stopped.tactics == ["defense-evasion"]
    assert stopped.id.startswith("SIGMA-") and stopped.source == "sigma"


def test_exact_match_is_case_insensitive(case: Case) -> None:
    assert count(case, {"s": {"eventName": "stoplogging"}, "condition": "s"}) == 1
    assert count(case, {"s": {"eventName|cased": "stoplogging"}, "condition": "s"}) == 0


def test_lists_wildcards_and_modifiers(case: Case) -> None:
    both = count(case, {"s": {"eventName": ["StopLogging", "DeleteTrail"]}, "condition": "s"})
    assert both == 2
    assert count(case, {"s": {"eventName": "Stop*ging"}, "condition": "s"}) == 1
    assert count(case, {"s": {"eventName": "StopLoggin?"}, "condition": "s"}) == 1
    assert count(case, {"s": {"eventName|startswith": "StopLog"}, "condition": "s"}) == 1
    assert count(case, {"s": {"eventName|endswith": "opLogging"}, "condition": "s"}) == 1
    assert count(case, {"s": {"eventName|contains": "topLoggi"}, "condition": "s"}) == 1
    assert count(case, {"s": {"userAgent|contains|all": ["kali", "s3.cp"]}, "condition": "s"}) > 100
    assert count(case, {"s": {"eventName|re": "^(Stop|Delete)(Logging|Trail)$"}, "condition": "s"}) == 2


def test_nested_fields_and_null(case: Case) -> None:
    n = count(
        case, {"s": {"requestParameters.userName": "backup-svc-2", "eventName": "CreateAccessKey"}, "condition": "s"}
    )
    assert n == 2
    assert count(case, {"s": {"additionalEventData.MFAUsed": "No", "userIdentity.type": "Root"}, "condition": "s"}) == 3
    none = count(case, {"s": {"errorCode": None, "eventName": "StopLogging"}, "condition": "s"})
    assert none == 1
    assert count(case, {"s": {"userIdentity.sessionContext.ec2RoleDelivery|exists": True}, "condition": "s"}) > 100
    assert count(case, {"s": {"userIdentity.arn|exists": False, "userIdentity.type": "IAMUser"}, "condition": "s"}) == 0


def test_cidr_and_numbers(case: Case) -> None:
    attacker = count(case, {"s": {"sourceIPAddress|cidr": "203.0.113.0/24"}, "condition": "s"})
    assert attacker > 200
    assert count(case, {"s": {"sourceIPAddress|cidr": "203.0.113.200/32"}, "condition": "s"}) == 11
    assert count(case, {"s": {"additionalEventData.bytesTransferredOut|gt": 8_000_000}, "condition": "s"}) > 0
    with pytest.raises(UnsupportedFeature):
        compile_detection({"s": {"eventName|gt": "x"}, "condition": "s"})


def test_conditions(case: Case) -> None:
    det = {
        "sel_a": {"eventName": "StopLogging"},
        "sel_b": {"eventName": "DeleteTrail"},
        "filter": {"sourceIPAddress": "203.0.113.67"},
    }
    assert count(case, {**det, "condition": "1 of sel_*"}) == 2
    assert count(case, {**det, "condition": "all of sel_*"}) == 0
    assert count(case, {**det, "condition": "(sel_a or sel_b) and not filter"}) == 0
    assert count(case, {**det, "condition": "any of them"}) > 2
    assert count(case, {**det, "condition": ["sel_a"]}) == 1


def test_list_of_maps_and_keywords(case: Case) -> None:
    det = {"s": [{"eventName": "StopLogging"}, {"eventName": "DeleteTrail"}], "condition": "s"}
    assert count(case, det) == 2
    assert count(case, {"k": ["sys-maintenance-update"], "condition": "k"}) >= 2
    assert count(case, {"k": "backup-svc-2", "condition": "k"}) > 2


def test_fieldref(case: Case) -> None:
    n = count(
        case,
        {
            "s": {"eventName": "CreateAccessKey", "requestParameters.userName|fieldref": "userIdentity.userName"},
            "condition": "s",
        },
    )
    assert n == 0


@pytest.mark.parametrize(
    "detection,msg",
    [
        ({"s": {"eventName|base64": "x"}, "condition": "s"}, "base64"),
        ({"s": {"eventName": "x"}, "condition": "s | count() > 5"}, "aggregation"),
        ({"s": {"eventName": "x"}, "condition": "s", "timeframe": "5m"}, "timeframe"),
        ({"s": {"eventName": "x"}, "condition": "t"}, "unknown identifier"),
        ({"s": {"eventName": "x"}, "condition": "(s"}, "condition"),
        ({"s": {"eventName": "x"}, "condition": "s s"}, "unexpected token"),
        ({"s": {"eventName": "x"}, "condition": "1 of x*"}, "matches no"),
        ({"s": {"eventName": "x"}}, "condition"),
        ({"s": {}, "condition": "s"}, "empty"),
        ({"s": {"eventName": []}, "condition": "s"}, "empty value"),
        ({"s": [{"a": 1}, "b"], "condition": "s"}, "mixed"),
        ({"s": {"bad field!": 1}, "condition": "s"}, "plain"),
        ({"s": {"eventName": "x"}, "condition": ["s", "s"]}, "multiple"),
    ],
)
def test_unsupported(detection: dict[str, Any], msg: str) -> None:
    with pytest.raises(UnsupportedFeature, match=msg):
        compile_detection(detection)


def test_logsource_and_tags() -> None:
    with pytest.raises(UnsupportedFeature):
        sigma_from_dict({**sigma({"s": {"a": 1}, "condition": "s"}), "logsource": {"product": "windows"}})
    r = sigma_from_dict(
        sigma(
            {"s": {"eventName": "x"}, "condition": "s"},
            tags=["attack.persistence", "attack.t1098.001", "attack.g0016", "attack.s0001"],
            level="informational",
        )
    )
    assert r.attack == ["T1098.001"] and r.tactics == ["persistence"] and r.severity == "info"


def test_field_sql_paths() -> None:
    assert field_sql("eventName") == "event_name"
    assert "request_parameters" in field_sql("requestParameters.bucketPolicy.Statement")
    assert field_sql("requestParameters") == "CAST(request_parameters AS VARCHAR)"
    assert "raw" in field_sql("serviceEventDetails.keyId")


def test_native_loader_detects_sigma_shape(tmp_path: Path) -> None:
    doc = sigma({"s": {"eventName": "DeleteTrail"}, "condition": "s"})
    f = tmp_path / "s.yml"
    f.write_text(yaml.safe_dump(doc), encoding="utf-8")
    rules = load_rules([f])
    assert rules[-1].source == "sigma"


@pytest.mark.parametrize(
    "doc,msg",
    [
        ({"id": "X", "title": "t", "severity": "high", "description": "d"}, "missing"),
        (
            {"id": "X", "title": "t", "severity": "urgent", "description": "d", "detection": {"condition": "s"}},
            "severity",
        ),
        (
            {
                "id": "X",
                "title": "t",
                "severity": "low",
                "description": "d",
                "detection": {"s": {"eventName|nope": 1}, "condition": "s"},
            },
            "modifier",
        ),
        (
            {
                "id": "X",
                "title": "t",
                "severity": "low",
                "description": "d",
                "detection": {"s": {"eventName": 1}, "condition": "s"},
                "aggregate": {"type": "weird"},
            },
            "aggregate",
        ),
        (
            {
                "id": "X",
                "title": "t",
                "severity": "low",
                "description": "d",
                "detection": {"s": {"eventName": 1}, "condition": "s"},
                "aggregate": {"type": "new_value"},
            },
            "field",
        ),
        (
            {
                "id": "X",
                "title": "t",
                "severity": "low",
                "description": "d",
                "detection": {"s": {"eventName": 1}, "condition": "s"},
                "cluster_gap": "soon",
            },
            "duration",
        ),
    ],
)
def test_native_rule_validation(doc: dict[str, Any], msg: str) -> None:
    with pytest.raises(RuleError, match=msg):
        rule_from_dict(doc)


def test_duplicate_ids_rejected(tmp_path: Path) -> None:
    f = tmp_path / "dup.yml"
    f.write_text(
        "id: TH-001\ntitle: t\nseverity: low\ndescription: d\ndetection: {s: {eventName: x}, condition: s}\n",
        encoding="utf-8",
    )
    with pytest.raises(RuleError, match="duplicate"):
        load_rules([f])


def test_invalid_yaml_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "bad.yml").write_text("title: [unclosed", encoding="utf-8")
    (tmp_path / "list.yml").write_text("- a\n- b\n", encoding="utf-8")
    (tmp_path / "corr.yml").write_text("title: c\ncorrelation: {type: event_count}\n", encoding="utf-8")
    rep = load_sigma([tmp_path])
    reasons = " ".join(w for _, w in rep.skipped)
    assert "invalid YAML" in reasons and "not a mapping" in reasons and "correlation" in reasons
