"""Live mode against botocore Stubber: no AWS account, no network.

These tests drive the real boto3 clients with stubbed responses, so request shapes are
validated by botocore against the actual API models.
"""

from __future__ import annotations

import gzip
import io
import json
from datetime import UTC, datetime
from typing import Any

import boto3
import pytest
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber

from trailhound.case import get_meta, open_case
from trailhound.investigate import Investigator, Lead
from trailhound.live import LiveError, LiveSource, fetch_for_investigation

NOW = datetime(2026, 10, 12, tzinfo=UTC)
LEAKED = "AKIAIOSFODNN7EXAMPLE"
NEW_KEY = "AKIAATTACKER00000001"
INVESTIGATOR_KEY = "AKIAINVESTIGATOR0001"


def record(event_id: str, name: str, key: str, user: str, t: str, **extra: Any) -> dict[str, Any]:
    rec = {
        "eventVersion": "1.11",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLE",
            "accountId": "111122223333",
            "arn": f"arn:aws:iam::111122223333:user/{user}",
            "accessKeyId": key,
            "userName": user,
        },
        "eventTime": t,
        "eventSource": "iam.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.66",
        "userAgent": "aws-cli/2.15.30",
        "requestParameters": None,
        "responseElements": None,
        "eventID": event_id,
        "readOnly": False,
        "eventType": "AwsApiCall",
        "recipientAccountId": "111122223333",
        "eventCategory": "Management",
    }
    rec.update(extra)
    return rec


def lookup_item(rec: dict[str, Any]) -> dict[str, Any]:
    return {"EventId": rec["eventID"], "EventName": rec["eventName"], "CloudTrailEvent": json.dumps(rec)}


class Clients:
    """One real boto3 client per (service, region), each wrapped in a Stubber."""

    def __init__(self, session: Any) -> None:
        self.session = session
        self.clients: dict[tuple[str, str], Any] = {}
        self.stubs: dict[tuple[str, str], Stubber] = {}

    def stub(self, service: str, region: str) -> Stubber:
        key = (service, region)
        if key not in self.stubs:
            client = self.session.client(service, region_name=region)
            self.clients[key] = client
            self.stubs[key] = Stubber(client)
            self.stubs[key].activate()
        return self.stubs[key]

    def __call__(self, service: str, region: str) -> Any:
        self.stub(service, region)
        return self.clients[(service, region)]

    def done(self) -> None:
        for s in self.stubs.values():
            s.assert_no_pending_responses()


@pytest.fixture
def session() -> Any:
    return boto3.Session(aws_access_key_id=INVESTIGATOR_KEY, aws_secret_access_key="x", region_name="us-east-1")


def lookup_params(attr: str, value: str, token: str | None = None) -> dict[str, Any]:
    p: dict[str, Any] = {
        "LookupAttributes": [{"AttributeKey": attr, "AttributeValue": value}],
        "StartTime": ANY,
        "EndTime": ANY,
        "MaxResults": 50,
    }
    if token:
        p["NextToken"] = token
    return p


def test_fetch_follows_pivots_across_regions(session: Any, tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRAILHOUND_CASES", str(tmp_path))
    clients = Clients(session)
    clients.stub("sts", "us-east-1").add_response(
        "get_caller_identity",
        {
            "Account": "111122223333",
            "Arn": "arn:aws:iam::111122223333:user/responder",
            "UserId": "AIDAINVESTIGATOR00001",
        },
    )
    clients.stub("ec2", "us-east-1").add_response(
        "describe_regions",
        {"Regions": [{"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]},
        {"AllRegions": False},
    )
    created = record(
        "e2",
        "CreateAccessKey",
        LEAKED,
        "svc-legacy-deploy",
        "2026-10-08T02:24:00Z",
        requestParameters={"userName": "alice"},
        responseElements={"accessKey": {"accessKeyId": NEW_KEY, "userName": "alice", "status": "Active"}},
    )
    first = record("e1", "GetCallerIdentity", LEAKED, "svc-legacy-deploy", "2026-10-08T02:13:00Z")
    ct_use1 = clients.stub("cloudtrail", "us-east-1")
    # Round 1: the leaked key. Paginated in us-east-1, with one throttle in between.
    ct_use1.add_response(
        "lookup_events", {"Events": [lookup_item(first)], "NextToken": "t1"}, lookup_params("AccessKeyId", LEAKED)
    )
    ct_use1.add_client_error("lookup_events", service_error_code="ThrottlingException", http_status_code=400)
    ct_use1.add_response(
        "lookup_events", {"Events": [lookup_item(created)]}, lookup_params("AccessKeyId", LEAKED, "t1")
    )
    clients.stub("cloudtrail", "eu-west-1").add_response(
        "lookup_events", {"Events": []}, lookup_params("AccessKeyId", LEAKED)
    )
    # Round 2: the key the attacker created is fetched automatically.
    used = record(
        "e3",
        "AttachUserPolicy",
        NEW_KEY,
        "alice",
        "2026-10-08T02:25:00Z",
        requestParameters={"userName": "svc-legacy-deploy", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
    )
    ct_use1.add_response("lookup_events", {"Events": [lookup_item(used)]}, lookup_params("AccessKeyId", NEW_KEY))
    clients.stub("cloudtrail", "eu-west-1").add_response(
        "lookup_events", {"Events": []}, lookup_params("AccessKeyId", NEW_KEY)
    )
    sleeps: list[float] = []
    source = LiveSource(session, client_factory=clients, sleep=sleeps.append, now=NOW)
    _, con = open_case("live-test")
    res = fetch_for_investigation(con, source, [Lead("access_key", LEAKED)], max_depth=3)
    clients.done()
    assert res.account == "111122223333" and res.regions == ["eu-west-1", "us-east-1"]
    assert sleeps == [0.5]  # backed off once on the throttle
    assert [f.value for f in res.fetches] == [LEAKED, NEW_KEY]
    assert res.events == 3 and res.api_calls == 8
    log = con.execute("SELECT value, api_calls, events, regions FROM fetch_log ORDER BY fetched_at").fetchall()
    assert [r[0] for r in log] == [LEAKED, NEW_KEY] and log[0][2] == 2
    # The cache makes the investigation reproducible offline.
    inv = Investigator(con).run([Lead("access_key", LEAKED)])
    assert {e["event_id"] for e in inv.events} == {"e1", "e2", "e3"}
    assert get_meta(con, "created") is not None


def test_refuses_to_use_the_investigated_key(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRAILHOUND_CASES", str(tmp_path))
    leaked_session = boto3.Session(aws_access_key_id=LEAKED, aws_secret_access_key="x", region_name="us-east-1")
    source = LiveSource(leaked_session, client_factory=lambda s, r: None, now=NOW)
    _, con = open_case("refuse")
    with pytest.raises(LiveError, match="refusing"):
        fetch_for_investigation(con, source, [Lead("access_key", LEAKED)], max_depth=1)


def test_ip_seeds_are_not_supported_live(session: Any, tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRAILHOUND_CASES", str(tmp_path))
    _, con = open_case("ip")
    with pytest.raises(LiveError, match="access key or user"):
        fetch_for_investigation(con, LiveSource(session, now=NOW), [Lead("ip", "203.0.113.66")], max_depth=1)


def test_region_errors_are_logged_not_fatal(session: Any) -> None:
    clients = Clients(session)
    clients.stub("cloudtrail", "us-east-1").add_client_error(
        "lookup_events", service_error_code="AccessDeniedException", service_message="not allowed"
    )
    source = LiveSource(session, regions=["us-east-1"], client_factory=clients, now=NOW)
    recs, log = source.lookup("Username", "alice")
    assert recs == [] and "us-east-1" in log.errors and log.api_calls == 1


def test_throttling_gives_up_after_retries(session: Any) -> None:
    clients = Clients(session)
    stub = clients.stub("cloudtrail", "us-east-1")
    for _ in range(3):
        stub.add_client_error("lookup_events", service_error_code="ThrottlingException", http_status_code=400)
    source = LiveSource(
        session, regions=["us-east-1"], client_factory=clients, sleep=lambda s: None, now=NOW, max_retries=2
    )
    _, log = source.lookup("AccessKeyId", LEAKED)
    assert "us-east-1" in log.errors and log.api_calls == 3


def test_trail_bucket(session: Any) -> None:
    clients = Clients(session)
    s3 = clients.stub("s3", "us-east-1")
    recent = "AWSLogs/111122223333/CloudTrail/us-east-1/2026/10/08/x.json.gz"
    old = "AWSLogs/111122223333/CloudTrail/us-east-1/2026/01/02/y.json.gz"
    s3.add_response(
        "list_objects_v2",
        {
            "Contents": [{"Key": recent}, {"Key": old}, {"Key": "digest.txt"}],
            "IsTruncated": True,
            "NextContinuationToken": "c1",
        },
        {"Bucket": "trail-bucket", "Prefix": "AWSLogs/"},
    )
    body = gzip.compress(
        json.dumps({"Records": [record("e9", "ListUsers", LEAKED, "svc", "2026-10-08T02:00:00Z")]}).encode()
    )
    s3.add_response(
        "get_object", {"Body": StreamingBody(io.BytesIO(body), len(body))}, {"Bucket": "trail-bucket", "Key": recent}
    )
    s3.add_response(
        "list_objects_v2",
        {"Contents": [], "IsTruncated": False},
        {"Bucket": "trail-bucket", "Prefix": "AWSLogs/", "ContinuationToken": "c1"},
    )
    source = LiveSource(session, client_factory=clients, now=NOW, days=30)
    recs, log = source.read_bucket("s3://trail-bucket/AWSLogs/")
    clients.done()
    assert [r["eventID"] for r in recs] == ["e9"] and log.api_calls == 3
    with pytest.raises(LiveError):
        source.read_bucket("trail-bucket")


def test_explicit_regions_skip_describe(session: Any) -> None:
    source = LiveSource(session, regions=["eu-west-1"], client_factory=lambda s, r: None, now=NOW, days=500)
    assert source.regions() == ["eu-west-1"] and source.days == 90
    assert source.own_key() == INVESTIGATOR_KEY
