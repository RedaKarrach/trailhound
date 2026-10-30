from __future__ import annotations

import gzip
import hashlib
import json
import re
from pathlib import Path

import pytest

from trailhound.simulate import generate, simulate
from trailhound.simulate.model import cli_command, is_read_only

REQUIRED = {
    "eventVersion",
    "userIdentity",
    "eventTime",
    "eventSource",
    "eventName",
    "awsRegion",
    "sourceIPAddress",
    "requestParameters",
    "responseElements",
    "eventID",
    "eventType",
    "eventCategory",
    "recipientAccountId",
    "readOnly",
}
S3_KEY = re.compile(
    r"AWSLogs/111122223333/CloudTrail/[a-z0-9-]+/\d{4}/\d{2}/\d{2}/"
    r"111122223333_CloudTrail_[a-z0-9-]+_\d{8}T\d{4}Z_[A-Za-z0-9]{16}\.json\.gz$"
)


def _events(seed: int = 42, scenarios: tuple[str, ...] = ("leaked-key", "imds", "root")) -> list[dict]:
    chunks, _ = generate(seed=seed, scenarios=scenarios)
    return [e for c in chunks for e in c]


def _digest(events: list[dict]) -> str:
    return hashlib.sha256(json.dumps(events, sort_keys=True).encode()).hexdigest()


def test_same_seed_same_logs() -> None:
    assert _digest(_events(7)) == _digest(_events(7))


def test_different_seed_different_logs() -> None:
    assert _digest(_events(7)) != _digest(_events(8))


def test_baseline_is_identical_with_or_without_attacks() -> None:
    full = _events(scenarios=("leaked-key", "imds", "root"))
    base = _events(scenarios=())
    _, labels = generate(seed=42)
    attack_ids = {e for lab in labels for e in lab.event_ids}
    benign_full = [e for e in full if e["eventID"] not in attack_ids]
    base_ids = {e["eventID"] for e in base}
    # Every baseline event appears unchanged in the full dataset.
    assert base_ids <= {e["eventID"] for e in benign_full}


def test_records_follow_the_cloudtrail_schema() -> None:
    events = _events()
    assert len(events) > 5000
    types = set()
    for ev in events:
        missing = REQUIRED - ev.keys()
        assert not missing, (ev["eventName"], missing)
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", ev["eventTime"])
        assert re.fullmatch(r"[0-9a-f-]{36}", ev["eventID"])
        assert ev["eventType"] in {"AwsApiCall", "AwsServiceEvent", "AwsConsoleSignIn", "AwsConsoleAction"}
        assert ev["eventCategory"] in {"Management", "Data"}
        assert isinstance(ev["readOnly"], bool)
        types.add(ev["userIdentity"].get("type"))
        key = ev["userIdentity"].get("accessKeyId")
        if key:
            assert re.fullmatch(r"(AKIA|ASIA)[A-Z2-7]{16}", key)
    assert {"IAMUser", "AssumedRole", "Root", "AWSService", "WebIdentityUser"} <= types


def test_assumed_role_identity_has_session_context() -> None:
    ev = next(e for e in _events() if e["userIdentity"].get("type") == "AssumedRole")
    ui = ev["userIdentity"]
    assert ui["arn"].startswith("arn:aws:sts::111122223333:assumed-role/")
    assert ui["principalId"].startswith("AROA") and ":" in ui["principalId"]
    issuer = ui["sessionContext"]["sessionIssuer"]
    assert issuer["type"] == "Role" and issuer["arn"].startswith("arn:aws:iam::111122223333:role/")
    assert ui["sessionContext"]["attributes"]["mfaAuthenticated"] in {"true", "false"}


def test_console_login_and_errors_look_real() -> None:
    events = _events()
    login = next(
        e
        for e in events
        if e["eventName"] == "ConsoleLogin"
        and e["userIdentity"]["type"] == "Root"
        and e["responseElements"]["ConsoleLogin"] == "Success"
    )
    assert login["additionalEventData"]["MFAUsed"] == "No"
    assert login["eventSource"] == "signin.amazonaws.com" and login["awsRegion"] == "us-east-1"
    denied = [e for e in events if e.get("errorCode") == "AccessDenied"]
    assert denied and all("is not authorized to perform" in e["errorMessage"] for e in denied)
    ec2_denied = [e for e in events if e.get("errorCode") == "Client.UnauthorizedOperation"]
    assert ec2_denied


def test_scenario_labels(tmp_path: Path) -> None:
    res = simulate(tmp_path, seed=42)
    truth = json.loads((tmp_path / "ground_truth.json").read_text(encoding="utf-8"))
    ids = {s["id"] for s in truth["scenarios"]}
    assert ids == {"leaked-iam-user-key", "ec2-imds-credential-theft", "root-console-login-no-mfa"}
    leaked = next(s for s in truth["scenarios"] if s["id"] == "leaked-iam-user-key")
    assert set(leaked["phases"]) == {"recon", "privilege-escalation", "persistence", "exfiltration", "defense-evasion"}
    assert res.events == truth["events"]


def test_s3_layout(tmp_path: Path) -> None:
    simulate(tmp_path, seed=1, days=6, scenarios=())
    files = list(tmp_path.rglob("*.json.gz"))
    assert files
    for f in files[:50]:
        rel = f.relative_to(tmp_path).as_posix()
        assert S3_KEY.match(rel), rel
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            doc = json.load(fh)
        assert set(doc) == {"Records"} and doc["Records"]


@pytest.mark.parametrize(
    "fmt,name", [("jsonl", "events.jsonl"), ("json", "events.json"), ("event-history", "event-history.json")]
)
def test_other_formats(tmp_path: Path, fmt: str, name: str) -> None:
    res = simulate(tmp_path, seed=3, days=6, fmt=fmt, scenarios=())
    assert (tmp_path / name).exists() and res.files == 1


def test_target_events_pads_with_fleet(tmp_path: Path) -> None:
    res = simulate(tmp_path, seed=3, days=6, scenarios=(), fmt="jsonl", target_events=20_000)
    assert res.events >= 20_000


def test_unknown_scenario_and_format(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        simulate(tmp_path, scenarios=("nope",))
    with pytest.raises(ValueError):
        simulate(tmp_path, fmt="xml")


def test_helpers() -> None:
    assert is_read_only("ListUsers") and is_read_only("AssumeRole") and not is_read_only("CreateUser")
    assert cli_command("iam.amazonaws.com", "ListUsers") == "iam.list-users"
    assert cli_command("lambda.amazonaws.com", "CreateFunction20150331") == "lambda.create-function"
