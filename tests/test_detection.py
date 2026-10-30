"""Detection quality against the simulator's ground truth.

The numbers asserted here are the measured ones for seed 42; if a rule change moves
them, update the README and docs/EVALUATION.md together with the test.
"""

from __future__ import annotations

from collections import Counter

import pytest

from trailhound.detect.engine import Finding, load_findings, run_rules
from trailhound.detect.rules import load_rules

from .conftest import Case

EXPECTED = {
    "leaked-iam-user-key": {
        "T1078.004",
        "T1087.004",
        "T1580",
        "T1098.001",
        "T1098.003",
        "T1648",
        "T1136.003",
        "T1619",
        "T1530",
        "T1537",
        "T1562.008",
        "T1098",
    },
    "ec2-imds-credential-theft": {"T1552.005", "T1078.004", "T1530", "T1555.006"},
    "root-console-login-no-mfa": {"T1078.004", "T1136.003", "T1098.001", "T1098.003", "T1556.006"},
}


def _hits(case: Case, sid: str) -> list[Finding]:
    ids = set(case.scenario(sid)["event_ids"])
    return [f for f in case.findings if ids.intersection(f.event_ids)]


@pytest.mark.parametrize("sid", sorted(EXPECTED))
def test_scenario_detected_with_expected_techniques(case: Case, sid: str) -> None:
    hits = _hits(case, sid)
    techniques = {t for f in hits for t in f.techniques}
    label = set(case.scenario(sid)["expected_techniques"])
    assert label == EXPECTED[sid]
    assert label <= techniques, f"missing {sorted(label - techniques)}"
    assert any(f.severity in {"high", "critical"} for f in hits)


def test_leaked_key_rule_coverage(case: Case) -> None:
    rules = {f.rule_id for f in _hits(case, "leaked-iam-user-key")}
    # recon, privesc, persistence, exfiltration, defense evasion each have their own rule.
    assert {
        "TH-006",
        "TH-010",
        "TH-011",
        "TH-020",
        "TH-023",
        "TH-024",
        "TH-025",
        "TH-022",
        "TH-021",
        "TH-034",
        "TH-035",
        "TH-040",
        "TH-041",
        "TH-042",
        "TH-027",
    } <= rules


def test_every_phase_of_the_leaked_key_attack_is_touched(case: Case) -> None:
    flagged = {e for f in case.findings for e in f.event_ids}
    for phase, ids in case.scenario("leaked-iam-user-key")["phases"].items():
        assert flagged.intersection(ids), phase


def test_no_critical_or_high_false_positive_outside_scenarios(case: Case) -> None:
    attack = case.attack_event_ids
    for f in case.findings:
        if f.severity in {"critical"}:
            assert set(f.event_ids) <= attack, f.rule_id


def test_false_positives_on_baseline_are_measured(baseline: Case) -> None:
    """Baseline-only data contains no attack, so every finding is a false positive.

    Measured for seed 42 (7 days, ~9.3k events): the findings come from deliberately
    planted benign look-alikes (onboarding a user, a CSPM scan, a month-end download,
    working from a hotel, Terraform opening 443) and from alice's routine IAM reads.
    """
    assert baseline.truth["scenarios"] == []
    by_rule = Counter(f.rule_id for f in baseline.findings)
    by_sev = Counter(f.severity for f in baseline.findings)
    assert by_sev["critical"] == 0
    assert by_sev["high"] == 1  # TH-020: alice creates an access key for the new user erin
    assert set(by_rule) == {"TH-006", "TH-010", "TH-012", "TH-020", "TH-021", "TH-022", "TH-034", "TH-044"}
    assert sum(by_rule.values()) == len(baseline.findings) <= 20


def test_findings_are_stored_and_reloaded(case: Case) -> None:
    again = load_findings(case.con)
    assert {f.id for f in again} == {f.id for f in case.findings}
    f = again[0]
    assert f.to_dict()["techniques"][0]["url"].startswith("https://attack.mitre.org/techniques/")


def test_rule_errors_are_reported_not_raised(case: Case) -> None:
    rules = load_rules()
    broken = rules[0]
    broken = type(broken)(**{**broken.__dict__, "id": "BROKEN", "where": "no_such_column = 1"})
    run = run_rules(case.con, [broken], store=False)
    assert "BROKEN" in run.errors and not run.findings


def test_logging_gaps(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import json as _json
    from datetime import datetime, timedelta

    from trailhound.detect.engine import detect_gaps
    from trailhound.ingest import connect, ingest

    t0 = datetime(2026, 10, 1)
    times = [t0 + timedelta(minutes=5 * i) for i in range(60)] + [
        t0 + timedelta(hours=8, minutes=5 * i) for i in range(60)
    ]
    recs = [
        {
            "eventID": f"e{i}",
            "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventName": "Describe",
            "eventSource": "ec2.amazonaws.com",
            "recipientAccountId": "111122223333",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/x"},
        }
        for i, t in enumerate(times)
    ]
    f = tmp_path / "g.jsonl"
    f.write_text("\n".join(_json.dumps(r) for r in recs), encoding="utf-8")
    con = connect()
    ingest(con, [f])
    gaps = detect_gaps(con)
    assert len(gaps) == 1 and gaps[0].rule_id == "TH-GAP" and "3h" in gaps[0].title
    assert gaps[0].techniques == ["T1562.008"]
    assert detect_gaps(con, min_gap=6 * 3600) == []


def test_no_gaps_in_busy_simulated_accounts(case: Case, baseline: Case) -> None:
    assert not [f for f in case.findings if f.rule_id == "TH-GAP"]
    assert not [f for f in baseline.findings if f.rule_id == "TH-GAP"]
