"""The fictional company "Acme" and its normal week in AWS.

Everything here is benign baseline activity. Some of it is deliberately the kind of
thing a detection rule may still flag (an admin creating a user, a security scanner
listing everything, a month-end report reading many objects, someone working from a
hotel). Those are what make the false-positive numbers honest.
"""

from __future__ import annotations

import random
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .model import (
    ACCOUNT_ID,
    UA_BOTO3,
    UA_CLI_LINUX,
    UA_CLI_MAC,
    UA_CONSOLE,
    UA_CONSOLE_MAC,
    UA_GHA,
    UA_JENKINS,
    UA_SSM_AGENT,
    UA_TERRAFORM,
    Actor,
    AWSService,
    Builder,
    IAMUser,
    Ids,
    Role,
    RoleSession,
    UserCreds,
    UserLogin,
    WebIdentity,
    aws_date,
    iso,
)

Event = dict[str, Any]
LEAKED_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
HOME_REGION = "eu-west-1"
REGIONS = ["eu-west-1", "us-east-1"]
SENSITIVE_BUCKET = "acme-finance-reports"
CONFIG_BUCKET = "acme-app-config"
TRAIL_NAME = "acme-main-trail"
TRAIL_ARN = f"arn:aws:cloudtrail:{HOME_REGION}:{ACCOUNT_ID}:trail/{TRAIL_NAME}"
VPCE_S3 = "vpce-0a1b2c3d4e5f60718"
VPCE_SSM = "vpce-0f9e8d7c6b5a40312"
NAT_IPS = ["192.0.2.200", "192.0.2.201"]

READS_ADMIN_CONSOLE: list[tuple[str, str, dict[str, Any] | None]] = [
    ("iam.amazonaws.com", "ListUsers", {"maxItems": 100}),
    ("iam.amazonaws.com", "ListRoles", {"maxItems": 100}),
    ("iam.amazonaws.com", "GetAccountSummary", None),
    ("iam.amazonaws.com", "ListPolicies", {"scope": "Local", "onlyAttached": False}),
    ("iam.amazonaws.com", "GetRole", {"roleName": "WebAppInstanceRole"}),
    ("ec2.amazonaws.com", "DescribeInstances", {"instancesSet": {}, "filterSet": {}}),
    ("ec2.amazonaws.com", "DescribeSecurityGroups", {"securityGroupSet": {}, "filterSet": {}}),
    ("ec2.amazonaws.com", "DescribeVpcs", {"vpcSet": {}, "filterSet": {}}),
    ("monitoring.amazonaws.com", "DescribeAlarms", {"maxRecords": 100}),
    ("s3.amazonaws.com", "ListBuckets", {"Host": "s3.amazonaws.com"}),
    ("cloudtrail.amazonaws.com", "DescribeTrails", {"includeShadowTrails": True}),
    ("cloudtrail.amazonaws.com", "LookupEvents", {"maxResults": 50}),
    ("ce.amazonaws.com", "GetCostAndUsage", {"granularity": "DAILY", "metrics": ["UnblendedCost"]}),
]
READS_DEV_CLI: list[tuple[str, str, dict[str, Any] | None]] = [
    ("sts.amazonaws.com", "GetCallerIdentity", None),
    ("s3.amazonaws.com", "ListBuckets", {"Host": "s3.amazonaws.com"}),
    ("lambda.amazonaws.com", "ListFunctions20150331", None),
    ("lambda.amazonaws.com", "GetFunction20150331v2", {"functionName": "orders-api"}),
    ("logs.amazonaws.com", "DescribeLogGroups", {"limit": 50}),
    ("logs.amazonaws.com", "FilterLogEvents", {"logGroupName": "/aws/lambda/orders-api", "limit": 100}),
    ("dynamodb.amazonaws.com", "DescribeTable", {"tableName": "orders"}),
    ("cloudformation.amazonaws.com", "DescribeStacks", {"stackName": "webapp-prod"}),
    ("ecr.amazonaws.com", "DescribeRepositories", None),
]
READS_ANALYST: list[tuple[str, str, dict[str, Any] | None]] = [
    (
        "athena.amazonaws.com",
        "StartQueryExecution",
        {"workGroup": "analysts", "queryExecutionContext": {"database": "finance"}},
    ),
    ("athena.amazonaws.com", "GetQueryExecution", {"queryExecutionId": "q"}),
    ("athena.amazonaws.com", "GetQueryResults", {"queryExecutionId": "q", "maxResults": 1000}),
    ("glue.amazonaws.com", "GetTables", {"databaseName": "finance"}),
]
READS_SECURITY: list[tuple[str, str, dict[str, Any] | None]] = [
    ("guardduty.amazonaws.com", "ListFindings", {"detectorId": "4cc8b0f3e2a1d0c9b8a7f6e5d4c3b2a1"}),
    ("guardduty.amazonaws.com", "GetFindings", {"detectorId": "4cc8b0f3e2a1d0c9b8a7f6e5d4c3b2a1"}),
    ("securityhub.amazonaws.com", "GetFindings", {"maxResults": 100}),
    ("cloudtrail.amazonaws.com", "LookupEvents", {"maxResults": 50}),
    ("cloudtrail.amazonaws.com", "GetTrailStatus", {"name": TRAIL_ARN}),
    ("config.amazonaws.com", "DescribeConfigRules", None),
    (
        "access-analyzer.amazonaws.com",
        "ListFindings",
        {"analyzerArn": f"arn:aws:access-analyzer:eu-west-1:{ACCOUNT_ID}:analyzer/acme"},
    ),
]
SCANNER_CALLS: list[tuple[str, str]] = (
    [
        ("iam.amazonaws.com", n)
        for n in (
            "ListUsers",
            "ListRoles",
            "ListPolicies",
            "ListGroups",
            "GetAccountPasswordPolicy",
            "ListMFADevices",
            "ListAccessKeys",
            "ListAttachedUserPolicies",
            "ListUserPolicies",
            "GetAccountSummary",
            "ListServerCertificates",
            "ListSAMLProviders",
        )
    ]
    + [
        ("ec2.amazonaws.com", n)
        for n in (
            "DescribeInstances",
            "DescribeSecurityGroups",
            "DescribeVpcs",
            "DescribeSnapshots",
            "DescribeImages",
            "DescribeVolumes",
            "DescribeNetworkAcls",
            "DescribeFlowLogs",
            "DescribeRegions",
        )
    ]
    + [
        ("s3.amazonaws.com", "ListBuckets"),
        ("s3.amazonaws.com", "GetBucketPolicy"),
        ("s3.amazonaws.com", "GetBucketPublicAccessBlock"),
        ("s3.amazonaws.com", "GetBucketEncryption"),
        ("cloudtrail.amazonaws.com", "DescribeTrails"),
        ("cloudtrail.amazonaws.com", "GetEventSelectors"),
        ("kms.amazonaws.com", "ListKeys"),
        ("kms.amazonaws.com", "GetKeyRotationStatus"),
        ("lambda.amazonaws.com", "ListFunctions20150331"),
        ("rds.amazonaws.com", "DescribeDBInstances"),
        ("guardduty.amazonaws.com", "ListDetectors"),
        ("config.amazonaws.com", "DescribeConfigurationRecorders"),
    ]
)
CONFIG_DESCRIBES = [
    ("ec2.amazonaws.com", "DescribeInstances"),
    ("ec2.amazonaws.com", "DescribeSecurityGroups"),
    ("ec2.amazonaws.com", "DescribeVolumes"),
    ("ec2.amazonaws.com", "DescribeNetworkInterfaces"),
    ("iam.amazonaws.com", "GetRole"),
    ("iam.amazonaws.com", "ListAttachedRolePolicies"),
    ("s3.amazonaws.com", "GetBucketPolicy"),
    ("s3.amazonaws.com", "GetBucketAcl"),
    ("lambda.amazonaws.com", "GetFunction20150331v2"),
    ("rds.amazonaws.com", "DescribeDBInstances"),
]


@dataclass
class Instance:
    name: str
    instance_id: str
    private_ip: str
    imds_version: str  # "1.0" for IMDSv1, "2.0" for IMDSv2


@dataclass
class Person:
    user: IAMUser
    ips: list[str]
    console_ua: str
    cli_ua: str | None
    reads: list[tuple[str, str, dict[str, Any] | None]]
    activity: tuple[int, int]  # events per working day (min, max)
    mfa: bool = True


@dataclass
class World:
    seed: int
    start: datetime
    days: int
    rng: random.Random = field(init=False)
    ids: Ids = field(init=False)
    b: Builder = field(init=False)

    def __post_init__(self) -> None:
        self.rng = random.Random(self.seed)
        self.ids = Ids(self.rng)
        self.b = Builder(self.ids)
        ids = self.ids

        def user(name: str, n_keys: int = 1) -> IAMUser:
            return IAMUser(name, ids.unique_id("AIDA"), [ids.access_key() for _ in range(n_keys)])

        self.alice = user("alice")
        self.bob = user("bob")
        self.carol = user("carol", 0)
        self.dave = user("dave")
        # The leaked key uses AWS's documentation example ID, so nobody mistakes it for a real one.
        self.legacy = IAMUser("svc-legacy-deploy", ids.unique_id("AIDA"), [LEAKED_KEY_ID])
        self.reporting = user("svc-reporting")
        self.people = [
            Person(
                self.alice, ["198.51.100.10", "198.51.100.21"], UA_CONSOLE, UA_CLI_MAC, READS_ADMIN_CONSOLE, (40, 90)
            ),
            Person(
                self.bob, ["198.51.100.11", "198.51.100.34"], UA_CONSOLE_MAC, UA_CLI_LINUX, READS_DEV_CLI, (50, 120)
            ),
            Person(self.carol, ["198.51.100.12"], UA_CONSOLE, None, READS_ANALYST, (20, 50)),
            Person(self.dave, ["198.51.100.13"], UA_CONSOLE, UA_CLI_LINUX, READS_SECURITY, (20, 45)),
        ]

        def role(name: str, path: str = "/") -> Role:
            return Role(name, ids.unique_id("AROA"), path=path)

        self.terraform_role = role("TerraformDeployRole")
        self.gha_role = role("GitHubActionsDeployRole")
        self.webapp_role = role("WebAppInstanceRole")
        self.lambda_admin_role = role("LambdaMaintenanceRole")
        self.admin_role = role("AcmeAdminRole")
        self.orders_role = role("OrdersFunctionRole")
        self.config_role = role("AWSServiceRoleForConfig", "/aws-service-role/config.amazonaws.com/")
        self.instances = [
            Instance("web-prod-1", ids.instance_id(), "10.0.1.21", "1.0"),
            Instance("web-prod-2", ids.instance_id(), "10.0.2.37", "2.0"),
        ]
        self.functions = [
            ("orders-api", self.orders_role),
            ("thumbnailer", self.orders_role),
            ("nightly-cleanup", self.lambda_admin_role),
        ]

    # ---------------------------------------------------------------- helpers

    def day(self, d: int) -> datetime:
        return self.start + timedelta(days=d)

    def is_weekday(self, d: int) -> bool:
        return self.day(d).weekday() < 5

    def jitter(self, t: datetime, seconds: int) -> datetime:
        return t + timedelta(seconds=self.rng.randint(0, max(seconds, 0)))

    def creds_response(self, key: str, role: Role, session: str, t: datetime) -> dict[str, Any]:
        expiration = t + timedelta(hours=1)
        return {
            "credentials": {
                "accessKeyId": key,
                "sessionToken": "IQoJb3JpZ2luX2VjE" + self.ids.hex(24),
                "expiration": aws_date(expiration),
            },
            "assumedRoleUser": {
                "assumedRoleId": f"{role.role_id}:{session}",
                "arn": f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/{role.name}/{session}",
            },
        }

    def assume_role(
        self,
        t: datetime,
        caller: Actor,
        role: Role,
        session: str,
        *,
        ip: str,
        ua: str,
        ec2: str | None = None,
        source_identity: str | None = None,
        invoked_by: str | None = None,
    ) -> tuple[Event, RoleSession]:
        key = self.ids.access_key(temporary=True)
        req: dict[str, Any] = {"roleArn": role.arn, "roleSessionName": session}
        if ec2 is None:
            req["durationSeconds"] = 3600
        if source_identity:
            req["sourceIdentity"] = source_identity
        resp = self.creds_response(key, role, session, t)
        if source_identity:
            resp["sourceIdentity"] = source_identity
        ev = self.b.event(
            t,
            caller,
            "sts.amazonaws.com",
            "AssumeRole",
            region=HOME_REGION,
            ip=ip,
            ua=ua,
            req=req,
            resp=resp,
            resources=[{"accountId": ACCOUNT_ID, "type": "AWS::IAM::Role", "ARN": role.arn}],
        )
        ev["awsRegion"] = HOME_REGION
        sess = RoleSession(
            role, session, key, t, ec2_role_delivery=ec2, source_identity=source_identity, invoked_by=invoked_by
        )
        return ev, sess

    def console_login(
        self, t: datetime, user: IAMUser, ip: str, ua: str, *, mfa: bool = True, ok: bool = True
    ) -> Event:
        add: dict[str, Any] = {
            "LoginTo": "https://console.aws.amazon.com/console/home?hashArgs=%23&isauthcode=true&state="
            "hashArgsFromTB_eu-west-1_" + self.ids.hex(16),
            "MobileVersion": "No",
            "MFAUsed": "Yes" if mfa else "No",
        }
        if mfa:
            add["MFAIdentifier"] = f"arn:aws:iam::{ACCOUNT_ID}:mfa/{user.name}"
        return self.b.event(
            t,
            UserLogin(user),
            "signin.amazonaws.com",
            "ConsoleLogin",
            region="us-east-1",
            ip=ip,
            ua=ua,
            req=None,
            resp={"ConsoleLogin": "Success" if ok else "Failure"},
            error=None if ok else ("Failed authentication", "Failed authentication"),
            read_only=False,
            event_type="AwsConsoleSignIn",
            additional=add,
            tls=False,
        )

    def s3_object(
        self,
        t: datetime,
        actor: Actor,
        name: str,
        bucket: str,
        key: str,
        *,
        ip: str,
        ua: str,
        region: str = HOME_REGION,
        vpce: str | None = None,
        size: int = 0,
        error: tuple[str, str] | None = None,
    ) -> Event:
        req = {"bucketName": bucket, "Host": f"{bucket}.s3.{region}.amazonaws.com", "key": key}
        add = {
            "SignatureVersion": "SigV4",
            "CipherSuite": "TLS_AES_128_GCM_SHA256",
            "bytesTransferredIn": size if name == "PutObject" else 0,
            "AuthenticationMethod": "AuthHeader",
            "x-amz-id-2": self.ids.hex(40),
            "bytesTransferredOut": size if name == "GetObject" and not error else 0,
        }
        return self.b.event(
            t,
            actor,
            "s3.amazonaws.com",
            name,
            region=region,
            ip=ip,
            ua=ua,
            req=req,
            resp=None,
            error=error,
            additional=add,
            vpce=vpce,
            resources=[
                {"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::{bucket}/{key}"},
                {"accountId": ACCOUNT_ID, "type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{bucket}"},
            ],
        )

    def call(
        self,
        t: datetime,
        actor: Actor,
        source: str,
        name: str,
        *,
        ip: str,
        ua: str,
        req: dict[str, Any] | None = None,
        resp: dict[str, Any] | None = None,
        region: str = HOME_REGION,
        error: tuple[str, str] | None = None,
        vpce: str | None = None,
    ) -> Event:
        return self.b.event(
            t, actor, source, name, region=region, ip=ip, ua=ua, req=req, resp=resp, error=error, vpce=vpce
        )

    # ---------------------------------------------------------------- baseline

    def baseline(self) -> Iterator[list[Event]]:
        """Yield the benign week in chunks (one list per generator) to keep memory flat."""
        yield list(self._people())
        yield list(self._service_accounts())
        yield list(self._ci_cd())
        for inst in self.instances:
            yield list(self.instance_activity(inst))
        yield list(self._lambdas())
        yield list(self._aws_config())
        yield list(self._benign_oddities())

    def _people(self) -> Iterator[Event]:
        for d in range(self.days):
            weekday = self.is_weekday(d)
            for p in self.people:
                if not weekday and self.rng.random() > 0.12:
                    continue
                start = self.day(d) + timedelta(hours=self.rng.uniform(7.0, 9.5))
                end = self.day(d) + timedelta(hours=self.rng.uniform(16.0, 18.5))
                if not weekday:
                    end = start + timedelta(hours=self.rng.uniform(0.3, 1.5))
                ip = p.ips[0] if weekday else p.ips[-1]
                mfa = p.mfa
                yield self.console_login(start, p.user, ip, p.console_ua, mfa=mfa)
                session = p.user.console_session(self.ids.access_key(temporary=True), start, mfa)
                n = self.rng.randint(*p.activity)
                if not weekday:
                    n = max(3, n // 6)
                span = (end - start).total_seconds()
                for _ in range(n):
                    t = start + timedelta(seconds=self.rng.uniform(30, span))
                    use_cli = p.cli_ua is not None and p.user.keys and self.rng.random() < 0.45
                    actor: Actor = p.user.with_key(p.user.keys[0]) if use_cli else session
                    ua = (p.cli_ua or p.console_ua) if use_cli else p.console_ua
                    source, name, req = self.rng.choice(p.reads)
                    yield self.call(t, actor, source, name, ip=ip, ua=ua, req=req)
                if p.user is self.carol and weekday:
                    for _ in range(self.rng.randint(3, 8)):
                        t = start + timedelta(seconds=self.rng.uniform(60, span))
                        key = f"monthly/2026-09/{self.rng.choice(['pnl', 'payroll', 'ar', 'ap'])}.parquet"
                        yield self.s3_object(
                            t,
                            session,
                            "GetObject",
                            SENSITIVE_BUCKET,
                            key,
                            ip=ip,
                            ua=p.console_ua,
                            size=self.rng.randint(20_000, 4_000_000),
                        )
            # alice occasionally uses Terraform through a role, with her name as source identity
            if weekday and d % 2 == 0:
                yield from self.terraform_run(self.day(d) + timedelta(hours=self.rng.uniform(10, 15)))

    def terraform_run(self, t: datetime, open_world_443: bool = False) -> Iterator[Event]:
        alice = self.alice.with_key(self.alice.keys[0])
        ip = "198.51.100.10"
        ev, sess = self.assume_role(
            t,
            alice,
            self.terraform_role,
            f"terraform-{self.ids.hex(8)}",
            ip=ip,
            ua=UA_TERRAFORM,
            source_identity="alice",
        )
        yield ev
        plan = [
            ("iam.amazonaws.com", "GetRole"),
            ("iam.amazonaws.com", "GetRolePolicy"),
            ("iam.amazonaws.com", "ListAttachedRolePolicies"),
            ("iam.amazonaws.com", "GetPolicy"),
            ("iam.amazonaws.com", "GetPolicyVersion"),
            ("ec2.amazonaws.com", "DescribeVpcs"),
            ("ec2.amazonaws.com", "DescribeSubnets"),
            ("ec2.amazonaws.com", "DescribeSecurityGroups"),
            ("ec2.amazonaws.com", "DescribeSecurityGroupRules"),
            ("ec2.amazonaws.com", "DescribeInstances"),
            ("ec2.amazonaws.com", "DescribeLaunchTemplates"),
            ("s3.amazonaws.com", "GetBucketPolicy"),
            ("s3.amazonaws.com", "GetBucketVersioning"),
            ("s3.amazonaws.com", "GetBucketAcl"),
            ("lambda.amazonaws.com", "GetFunction20150331v2"),
            ("dynamodb.amazonaws.com", "DescribeTable"),
            ("logs.amazonaws.com", "DescribeLogGroups"),
            ("kms.amazonaws.com", "DescribeKey"),
        ]
        cur = t
        for _ in range(self.rng.randint(25, 45)):
            cur += timedelta(seconds=self.rng.uniform(0.2, 3.0))
            source, name = self.rng.choice(plan)
            yield self.call(cur, sess, source, name, ip=ip, ua=UA_TERRAFORM)
        cur += timedelta(seconds=40)
        if open_world_443:
            req = {
                "groupId": "sg-0c0ffee0ddba11000",
                "ipPermissions": {
                    "items": [
                        {
                            "ipProtocol": "tcp",
                            "fromPort": 443,
                            "toPort": 443,
                            "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0", "description": "public ALB"}]},
                        }
                    ]
                },
            }
            yield self.call(
                cur,
                sess,
                "ec2.amazonaws.com",
                "AuthorizeSecurityGroupIngress",
                ip=ip,
                ua=UA_TERRAFORM,
                req=req,
                resp={"_return": True},
            )
        else:
            yield self.call(
                cur,
                sess,
                "iam.amazonaws.com",
                "PutRolePolicy",
                ip=ip,
                ua=UA_TERRAFORM,
                req={
                    "roleName": "OrdersFunctionRole",
                    "policyName": "orders-table-rw",
                    "policyDocument": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
                    '"Action":["dynamodb:GetItem","dynamodb:PutItem"],'
                    '"Resource":"arn:aws:dynamodb:eu-west-1:111122223333:'
                    'table/orders"}]}',
                },
            )

    def _service_accounts(self) -> Iterator[Event]:
        legacy = self.legacy.with_key(self.legacy.keys[0])
        reporting = self.reporting.with_key(self.reporting.keys[0])
        for d in range(self.days):
            if self.is_weekday(d):
                for _ in range(self.rng.randint(1, 3)):
                    t = self.day(d) + timedelta(hours=self.rng.uniform(9, 17))
                    yield from self.legacy_deploy(t, legacy)
            # nightly finance export
            t = self.day(d) + timedelta(hours=1, minutes=self.rng.randint(0, 10))
            ip, ua = "192.0.2.50", UA_BOTO3
            yield self.call(
                t,
                reporting,
                "athena.amazonaws.com",
                "StartQueryExecution",
                ip=ip,
                ua=ua,
                req={"workGroup": "reporting", "queryExecutionContext": {"database": "finance"}},
            )
            for _ in range(self.rng.randint(12, 22)):
                t += timedelta(seconds=self.rng.uniform(20, 120))
                key = f"daily/{self.day(d):%Y-%m-%d}/part-{self.rng.randint(0, 999):04d}.parquet"
                yield self.s3_object(
                    t,
                    reporting,
                    "GetObject",
                    SENSITIVE_BUCKET,
                    key,
                    ip=ip,
                    ua=ua,
                    size=self.rng.randint(10_000, 900_000),
                )
            yield self.s3_object(
                t + timedelta(seconds=30),
                reporting,
                "PutObject",
                SENSITIVE_BUCKET,
                f"reports/{self.day(d):%Y-%m-%d}.csv",
                ip=ip,
                ua=ua,
                size=81_920,
            )

    def legacy_deploy(self, t: datetime, legacy: UserCreds) -> Iterator[Event]:
        ip, ua = "192.0.2.30", UA_JENKINS
        steps = [
            ("sts.amazonaws.com", "GetCallerIdentity", None),
            ("cloudformation.amazonaws.com", "DescribeStacks", {"stackName": "legacy-batch"}),
            ("lambda.amazonaws.com", "GetFunction20150331v2", {"functionName": "nightly-cleanup"}),
            (
                "lambda.amazonaws.com",
                "UpdateFunctionCode20150331v2",
                {"functionName": "nightly-cleanup", "publish": True, "dryRun": False},
            ),
            ("lambda.amazonaws.com", "GetFunctionConfiguration20150331v2", {"functionName": "nightly-cleanup"}),
        ]
        for source, name, req in steps:
            t += timedelta(seconds=self.rng.uniform(2, 25))
            yield self.call(t, legacy, source, name, ip=ip, ua=ua, req=req)

    def _ci_cd(self) -> Iterator[Event]:
        gh = WebIdentity("token.actions.githubusercontent.com", "repo:acme/webapp:ref:refs/heads/main")
        for d in range(self.days):
            if not self.is_weekday(d):
                continue
            for _ in range(self.rng.randint(2, 6)):
                t = self.day(d) + timedelta(hours=self.rng.uniform(8, 19))
                ip = f"192.0.2.{self.rng.randint(100, 180)}"
                key = self.ids.access_key(temporary=True)
                session = "GitHubActions"
                resp = self.creds_response(key, self.gha_role, session, t)
                resp.update(
                    {
                        "subjectFromWebIdentityToken": gh.subject,
                        "audience": "sts.amazonaws.com",
                        "provider": f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com",
                    }
                )
                yield self.b.event(
                    t,
                    gh,
                    "sts.amazonaws.com",
                    "AssumeRoleWithWebIdentity",
                    region=HOME_REGION,
                    ip=ip,
                    ua=UA_GHA,
                    req={"roleArn": self.gha_role.arn, "roleSessionName": session, "durationSeconds": 3600},
                    resp=resp,
                    resources=[{"accountId": ACCOUNT_ID, "type": "AWS::IAM::Role", "ARN": self.gha_role.arn}],
                )
                sess = RoleSession(self.gha_role, session, key, t)
                steps = [
                    ("sts.amazonaws.com", "GetCallerIdentity"),
                    ("ecr.amazonaws.com", "GetAuthorizationToken"),
                    ("cloudformation.amazonaws.com", "DescribeStacks"),
                    ("cloudformation.amazonaws.com", "CreateChangeSet"),
                    ("cloudformation.amazonaws.com", "DescribeChangeSet"),
                    ("cloudformation.amazonaws.com", "ExecuteChangeSet"),
                ]
                steps += [("cloudformation.amazonaws.com", "DescribeStackEvents")] * self.rng.randint(3, 8)
                steps += [("lambda.amazonaws.com", "UpdateFunctionCode20150331v2")]
                for source, name in steps:
                    t += timedelta(seconds=self.rng.uniform(3, 40))
                    req: dict[str, Any] | None = (
                        {"stackName": "webapp-prod"} if source.startswith("cloudformation") else None
                    )
                    if name.startswith("UpdateFunctionCode"):
                        req = {"functionName": "orders-api", "publish": True}
                    yield self.call(t, sess, source, name, ip=ip, ua=UA_GHA, req=req)

    def instance_activity(self, inst: Instance) -> Iterator[Event]:
        """Instance profile credentials refreshed every 6h; SSM heartbeats, config reads, KMS."""
        ec2 = AWSService("ec2.amazonaws.com")
        end = self.day(self.days)
        t = self.start + timedelta(minutes=self.rng.randint(0, 50))
        while t < end:
            ev, sess = self.assume_role(
                t,
                ec2,
                self.webapp_role,
                inst.instance_id,
                ip="ec2.amazonaws.com",
                ua="ec2.amazonaws.com",
                ec2=inst.imds_version,
            )
            yield ev
            window_end = min(t + timedelta(hours=6), end)
            yield self.call(
                t + timedelta(seconds=5),
                sess,
                "secretsmanager.amazonaws.com",
                "GetSecretValue",
                ip=inst.private_ip,
                ua=UA_BOTO3,
                req={"secretId": "prod/webapp/db"},
            )
            cur = t + timedelta(seconds=self.rng.randint(10, 300))
            n = 0
            while cur < window_end:
                yield self.call(
                    cur,
                    sess,
                    "ssm.amazonaws.com",
                    "UpdateInstanceInformation",
                    ip=inst.private_ip,
                    ua=UA_SSM_AGENT,
                    vpce=VPCE_SSM,
                    req={
                        "instanceId": inst.instance_id,
                        "agentVersion": "3.3.859.0",
                        "agentStatus": "Active",
                        "platformType": "Linux",
                    },
                )
                if n % 6 == 0:
                    yield self.s3_object(
                        cur + timedelta(seconds=2),
                        sess,
                        "GetObject",
                        CONFIG_BUCKET,
                        "webapp/settings.json",
                        ip=inst.private_ip,
                        ua=UA_BOTO3,
                        vpce=VPCE_S3,
                        size=4096,
                    )
                if n % 12 == 0:
                    yield self.call(
                        cur + timedelta(seconds=3),
                        sess,
                        "kms.amazonaws.com",
                        "Decrypt",
                        ip=inst.private_ip,
                        ua=UA_BOTO3,
                        req={"encryptionAlgorithm": "SYMMETRIC_DEFAULT"},
                    )
                cur += timedelta(minutes=5, seconds=self.rng.randint(-20, 20))
                n += 1
            t = window_end

    def _lambdas(self) -> Iterator[Event]:
        svc = AWSService("lambda.amazonaws.com")
        end = self.day(self.days)
        for name, role in self.functions:
            t = self.start + timedelta(minutes=self.rng.randint(0, 120))
            while t < end:
                ev, sess = self.assume_role(t, svc, role, name, ip="lambda.amazonaws.com", ua="lambda.amazonaws.com")
                yield ev
                ip = self.rng.choice(NAT_IPS)
                yield self.call(
                    t + timedelta(seconds=1),
                    sess,
                    "kms.amazonaws.com",
                    "Decrypt",
                    ip=ip,
                    ua=UA_BOTO3,
                    req={"encryptionContext": {"LambdaFunctionName": name}},
                )
                yield self.call(
                    t + timedelta(seconds=2),
                    sess,
                    "ssm.amazonaws.com",
                    "GetParameter",
                    ip=ip,
                    ua=UA_BOTO3,
                    req={"name": f"/prod/{name}/config", "withDecryption": True},
                )
                t += timedelta(hours=self.rng.uniform(1.5, 4.0))

    def _aws_config(self) -> Iterator[Event]:
        end = self.day(self.days)
        t = self.start
        while t < end:
            sess = RoleSession(
                self.config_role,
                "AWSConfig-Describe",
                self.ids.access_key(temporary=True),
                t,
                invoked_by="config.amazonaws.com",
            )
            for source, name in CONFIG_DESCRIBES:
                cur = self.jitter(t, 120)
                yield self.call(cur, sess, source, name, ip="config.amazonaws.com", ua="config.amazonaws.com")
            t += timedelta(hours=1)
        rot = self.day(min(2, self.days - 1)) + timedelta(hours=3)
        yield {
            "eventVersion": "1.11",
            "userIdentity": {"accountId": ACCOUNT_ID, "invokedBy": "AWS Internal"},
            "eventTime": iso(rot),
            "eventSource": "kms.amazonaws.com",
            "eventName": "RotateKey",
            "awsRegion": HOME_REGION,
            "sourceIPAddress": "AWS Internal",
            "userAgent": "AWS Internal",
            "requestParameters": None,
            "responseElements": None,
            "eventID": self.ids.uuid(),
            "readOnly": False,
            "resources": [
                {
                    "accountId": ACCOUNT_ID,
                    "type": "AWS::KMS::Key",
                    "ARN": f"arn:aws:kms:{HOME_REGION}:{ACCOUNT_ID}:key/{self.ids.uuid()}",
                }
            ],
            "eventType": "AwsServiceEvent",
            "managementEvent": True,
            "recipientAccountId": ACCOUNT_ID,
            "serviceEventDetails": {"keyId": self.ids.uuid()},
            "eventCategory": "Management",
        }

    def _benign_oddities(self) -> Iterator[Event]:
        """Legitimate activity that looks a bit like an attack. Kept to measure false positives honestly."""
        rng = self.rng
        if self.days < 6:
            return
        # Day 0: bob mistypes his password twice before logging in.
        t = self.day(0) + timedelta(hours=8, minutes=3)
        for i in range(2):
            yield self.console_login(
                t + timedelta(seconds=20 * i), self.bob, "198.51.100.11", UA_CONSOLE_MAC, mfa=False, ok=False
            )
        # Day 1: month-end: carol pulls the whole September folder from the finance bucket.
        t = self.day(1) + timedelta(hours=10, minutes=12)
        carol = self.carol.console_session(self.ids.access_key(temporary=True), t, True)
        for i in range(rng.randint(70, 90)):
            yield self.s3_object(
                t + timedelta(seconds=4 * i),
                carol,
                "GetObject",
                SENSITIVE_BUCKET,
                f"monthly/2026-09/ledger-{i:03d}.parquet",
                ip="198.51.100.12",
                ua=UA_CONSOLE,
                size=rng.randint(50_000, 9_000_000),
            )
        # Day 2: alice onboards erin: user, console password, access key, group.
        t = self.day(2) + timedelta(hours=10, minutes=15)
        sess = self.alice.console_session(self.ids.access_key(temporary=True), t, True)
        ip = "198.51.100.10"
        erin_id = self.ids.unique_id("AIDA")
        yield self.call(
            t,
            sess,
            "iam.amazonaws.com",
            "CreateUser",
            ip=ip,
            ua=UA_CONSOLE,
            req={"userName": "erin"},
            resp={
                "user": {
                    "path": "/",
                    "userName": "erin",
                    "userId": erin_id,
                    "arn": f"arn:aws:iam::{ACCOUNT_ID}:user/erin",
                    "createDate": iso(t),
                }
            },
        )
        yield self.call(
            t + timedelta(seconds=40),
            sess,
            "iam.amazonaws.com",
            "AddUserToGroup",
            ip=ip,
            ua=UA_CONSOLE,
            req={"groupName": "developers", "userName": "erin"},
        )
        yield self.call(
            t + timedelta(seconds=55),
            sess,
            "iam.amazonaws.com",
            "CreateLoginProfile",
            ip=ip,
            ua=UA_CONSOLE,
            req={"userName": "erin", "passwordResetRequired": True},
            resp={"loginProfile": {"userName": "erin", "createDate": iso(t), "passwordResetRequired": True}},
        )
        erin_key = self.ids.access_key()
        yield self.call(
            t + timedelta(seconds=80),
            sess,
            "iam.amazonaws.com",
            "CreateAccessKey",
            ip=ip,
            ua=UA_CONSOLE,
            req={"userName": "erin"},
            resp={
                "accessKey": {
                    "accessKeyId": erin_key,
                    "status": "Active",
                    "userName": "erin",
                    "createDate": iso(t + timedelta(seconds=80)),
                }
            },
        )
        # Day 2: dave runs a CSPM scanner with his CLI key: hundreds of reads in a few minutes.
        t = self.day(2) + timedelta(hours=14, minutes=2)
        dave = self.dave.with_key(self.dave.keys[0])
        scanner_ua = UA_BOTO3 + " prowler/4.5.0"
        for i in range(rng.randint(180, 240)):
            source, name = rng.choice(SCANNER_CALLS)
            region = rng.choice(REGIONS)
            denied = name in {"ListServerCertificates", "DescribeFlowLogs"} and rng.random() < 0.5
            err = (
                ("AccessDenied", f"User: {self.dave.arn} is not authorized to perform: {source.split('.')[0]}:{name}")
                if denied
                else None
            )
            yield self.call(
                t + timedelta(seconds=1.3 * i),
                dave,
                source,
                name,
                ip="198.51.100.13",
                ua=scanner_ua,
                region=region,
                error=err,
            )
        # Day 3: Terraform opens 443 to the world for the new public load balancer.
        yield from self.terraform_run(self.day(3) + timedelta(hours=11), open_world_443=True)
        # Day 4: bob works from a hotel; his CLI key shows up from a new IP.
        t = self.day(4) + timedelta(hours=19, minutes=30)
        bob = self.bob.with_key(self.bob.keys[0])
        for i in range(rng.randint(8, 15)):
            source, name, req = rng.choice(READS_DEV_CLI)
            yield self.call(
                t + timedelta(minutes=2 * i), bob, source, name, ip="198.51.100.77", ua=UA_CLI_LINUX, req=req
            )

    def fleet(self, n: int) -> Iterator[list[Event]]:
        """Extra web servers, only used to scale the dataset for benchmarks."""
        for i in range(n):
            inst = Instance(f"web-fleet-{i}", self.ids.instance_id(), f"10.0.{3 + i // 250}.{10 + i % 250}", "2.0")
            yield list(self.instance_activity(inst))
