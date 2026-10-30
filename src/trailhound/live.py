"""Live mode: fetch CloudTrail events for an investigation straight from AWS, read-only.

Safety rules:
  * TrailHound never authenticates with the investigated key. It uses the investigator's
    own credentials (a boto3 profile or the environment) and refuses to run if those
    credentials are one of the keys under investigation.
  * Only read APIs are called: sts:GetCallerIdentity, ec2:DescribeRegions,
    cloudtrail:LookupEvents and, with --trail-bucket, s3:ListBucket / s3:GetObject.
    docs/IAM_POLICY.json is the matching least-privilege policy.

Events are fetched with LookupEvents (event history: last 90 days, management events
only), in every enabled region, filtered by AccessKeyId or Username. Every new key or
user found by the pivot rules is fetched in turn. Everything lands in the case's DuckDB
file with a fetch log, so the investigation can be re-run offline afterwards.
"""

from __future__ import annotations

import gzip
import json
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb

from .ingest import ingest
from .investigate import Investigator, Lead

MAX_LOOKBACK_DAYS = 90
LOOKUP_PAGE = 50
THROTTLE_CODES = {"ThrottlingException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded"}


class LiveError(RuntimeError):
    pass


ClientFactory = Callable[[str, str], Any]


@dataclass
class FetchLog:
    source: str
    attribute: str
    value: str
    regions: list[str]
    api_calls: int = 0
    events: int = 0
    errors: dict[str, str] = field(default_factory=dict)


@dataclass
class LiveResult:
    account: str | None
    regions: list[str]
    fetches: list[FetchLog] = field(default_factory=list)
    rounds: int = 0
    api_calls: int = 0  # every AWS call made, including the account and region lookups

    @property
    def events(self) -> int:
        return sum(f.events for f in self.fetches)


class LiveSource:
    """Talks to AWS with the investigator's own credentials."""

    def __init__(
        self,
        session: Any,
        *,
        regions: list[str] | None = None,
        days: int = MAX_LOOKBACK_DAYS,
        client_factory: ClientFactory | None = None,
        sleep: Callable[[float], None] = time.sleep,
        now: datetime | None = None,
        max_retries: int = 6,
    ) -> None:
        self.session = session
        self.requested_regions = regions
        self.days = max(1, min(days, MAX_LOOKBACK_DAYS))
        self.client_factory = client_factory or (lambda service, region: session.client(service, region_name=region))
        self.sleep = sleep
        self.now = now or datetime.now(UTC)
        self.max_retries = max_retries
        self._regions: list[str] | None = None
        self.api_calls = 0

    # ----------------------------------------------------------- guards
    def own_key(self) -> str | None:
        creds = self.session.get_credentials()
        return getattr(creds, "access_key", None) if creds is not None else None

    def guard(self, investigated: set[str]) -> None:
        mine = self.own_key()
        if mine and mine in investigated:
            raise LiveError(
                f"refusing to run: the AWS credentials in use are {mine}, which is under investigation. "
                "Use your own credentials (--profile) and never the leaked key."
            )

    # ----------------------------------------------------------- AWS calls
    def _call(self, fn: Callable[..., Any], **kwargs: Any) -> Any:
        delay = 0.5
        for attempt in range(self.max_retries + 1):
            try:
                self.api_calls += 1
                return fn(**kwargs)
            except Exception as exc:  # botocore ClientError, without importing botocore at module level
                code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
                if code in THROTTLE_CODES and attempt < self.max_retries:
                    self.sleep(delay)
                    delay = min(delay * 2, 8.0)
                    continue
                raise
        raise LiveError("unreachable")  # pragma: no cover

    def account(self) -> str | None:
        sts = self.client_factory("sts", "us-east-1")
        return str(self._call(sts.get_caller_identity).get("Account"))

    def regions(self) -> list[str]:
        if self._regions is not None:
            return self._regions
        if self.requested_regions and self.requested_regions != ["all"]:
            self._regions = list(self.requested_regions)
        else:
            ec2 = self.client_factory("ec2", "us-east-1")
            resp = self._call(ec2.describe_regions, AllRegions=False)
            self._regions = sorted(r["RegionName"] for r in resp.get("Regions", []))
        return self._regions

    def lookup(self, attribute: str, value: str) -> tuple[list[dict[str, Any]], FetchLog]:
        """All events with AccessKeyId/Username == value, in every region, over the lookback window."""
        log = FetchLog("lookup-events", attribute, value, self.regions())
        start = self.api_calls
        records: list[dict[str, Any]] = []
        for region in log.regions:
            ct = self.client_factory("cloudtrail", region)
            token: str | None = None
            try:
                while True:
                    kwargs: dict[str, Any] = {
                        "LookupAttributes": [{"AttributeKey": attribute, "AttributeValue": value}],
                        "StartTime": self.now - timedelta(days=self.days),
                        "EndTime": self.now,
                        "MaxResults": LOOKUP_PAGE,
                    }
                    if token:
                        kwargs["NextToken"] = token
                    resp = self._call(ct.lookup_events, **kwargs)
                    for item in resp.get("Events", []):
                        raw = item.get("CloudTrailEvent")
                        if raw:
                            records.append(json.loads(raw))
                    token = resp.get("NextToken")
                    if not token:
                        break
            except LiveError:
                raise
            except Exception as exc:
                log.errors[region] = str(exc).splitlines()[0][:200]
        log.api_calls = self.api_calls - start
        log.events = len(records)
        return records, log

    def read_bucket(self, uri: str) -> tuple[list[dict[str, Any]], FetchLog]:
        """Read a trail's S3 files (s3://bucket/prefix) for the lookback window; adds data events and older history."""
        if not uri.startswith("s3://"):
            raise LiveError("--trail-bucket must look like s3://bucket/optional/prefix")
        bucket, _, prefix = uri[5:].partition("/")
        log = FetchLog("s3", "bucket", uri, [])
        start = self.api_calls
        s3 = self.client_factory("s3", "us-east-1")
        since = (self.now - timedelta(days=self.days)).strftime("%Y/%m/%d")
        records: list[dict[str, Any]] = []
        token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"Bucket": bucket, "Prefix": prefix}
            if token:
                kwargs["ContinuationToken"] = token
            resp = self._call(s3.list_objects_v2, **kwargs)
            for obj in resp.get("Contents", []):
                key = obj["Key"]
                if not key.endswith(".json.gz"):
                    continue
                parts = key.split("/")
                date = "/".join(parts[-4:-1]) if len(parts) >= 4 else ""
                if date and date < since:
                    continue
                body = self._call(s3.get_object, Bucket=bucket, Key=key)["Body"].read()
                doc = json.loads(gzip.decompress(body))
                records.extend(doc.get("Records", []))
            token = resp.get("NextContinuationToken")
            if not resp.get("IsTruncated") or not token:
                break
        log.api_calls = self.api_calls - start
        log.events = len(records)
        return records, log


def _store(con: duckdb.DuckDBPyConnection, records: list[dict[str, Any]], tmp: Path, n: int) -> None:
    if not records:
        return
    f = tmp / f"fetch-{n:04d}.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    ingest(con, [f], append=True)


def _log(con: duckdb.DuckDBPyConnection, account: str | None, f: FetchLog) -> None:
    con.execute(
        "INSERT INTO fetch_log VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            datetime.now(UTC).replace(tzinfo=None),
            account,
            f.source,
            f.attribute,
            f.value,
            f.regions,
            f.api_calls,
            f.events,
            json.dumps(f.errors),
        ],
    )


def fetch_for_investigation(
    con: duckdb.DuckDBPyConnection,
    source: LiveSource,
    seeds: list[Lead],
    *,
    max_depth: int,
    trail_bucket: str | None = None,
) -> LiveResult:
    """Fetch the seeds' events, follow the pivot rules, fetch every new key/user, until nothing new turns up."""
    keys = {s.value for s in seeds if s.kind == "access_key"}
    source.guard(keys)
    if any(s.kind in {"ip", "principal"} for s in seeds):
        raise LiveError("live mode looks events up by access key or user name; use --access-key or --principal <user>")
    result = LiveResult(account=source.account(), regions=source.regions())
    fetched: set[Lead] = set()
    with tempfile.TemporaryDirectory(prefix="trailhound-live-") as td:
        tmp = Path(td)
        n = 0
        if trail_bucket:
            recs, log = source.read_bucket(trail_bucket)
            _store(con, recs, tmp, n)
            n += 1
            _log(con, result.account, log)
            result.fetches.append(log)
        pending = list(seeds)
        while pending and result.rounds <= max_depth:
            result.rounds += 1
            for lead in pending:
                if lead in fetched:
                    continue
                fetched.add(lead)
                if lead.kind == "access_key":
                    source.guard({lead.value})
                attribute = "AccessKeyId" if lead.kind == "access_key" else "Username"
                recs, log = source.lookup(attribute, lead.value)
                _store(con, recs, tmp, n)
                n += 1
                _log(con, result.account, log)
                result.fetches.append(log)
            if not _has_events(con):
                break
            inv = Investigator(con, max_depth=max_depth).run(seeds)
            pending = [lr.lead for lr in inv.leads if lr.lead.kind in {"access_key", "user"} and lr.lead not in fetched]
    result.api_calls = source.api_calls
    return result


def _has_events(con: duckdb.DuckDBPyConnection) -> bool:
    row = con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'events'").fetchone()
    return bool(row and row[0])


def session_for(profile: str | None) -> Any:
    try:
        import boto3
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise LiveError("live mode needs boto3: pip install 'trailhound[live]'") from exc
    return boto3.Session(profile_name=profile) if profile else boto3.Session()
