"""Injected attack scenarios. Each returns its events and a ground-truth label.

The labels list every event the attacker caused, the identities involved, and the
ATT&CK techniques a correct detection should report. Tests compare TrailHound's
output against these labels.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .model import (
    ACCOUNT_ID,
    UA_CONSOLE,
    UA_KALI,
    UA_STOLEN_BOTO,
    Actor,
    AWSService,
    IAMUser,
    RoleSession,
    RootCreds,
    RootLogin,
    access_denied,
    iso,
)
from .world import HOME_REGION, SENSITIVE_BUCKET, TRAIL_ARN, TRAIL_NAME, World

Event = dict[str, Any]
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
EXTERNAL_ACCOUNT = "999988887777"
ALL_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "ca-central-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-central-1",
    "eu-north-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "sa-east-1",
]


@dataclass
class Label:
    id: str
    name: str
    description: str
    start: str = ""
    end: str = ""
    attacker_ips: list[str] = field(default_factory=list)
    compromised: list[str] = field(default_factory=list)
    created_identities: list[str] = field(default_factory=list)
    access_keys: list[str] = field(default_factory=list)
    created_access_keys: list[str] = field(default_factory=list)
    created_users: list[str] = field(default_factory=list)
    role_sessions: list[dict[str, str]] = field(default_factory=list)
    privilege_changes: list[str] = field(default_factory=list)
    expected_techniques: list[str] = field(default_factory=list)
    phases: dict[str, list[str]] = field(default_factory=dict)
    event_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Recorder:
    """Collects a scenario's events and remembers which phase each belongs to."""

    def __init__(self, label: Label) -> None:
        self.label = label
        self.events: list[Event] = []
        self.phase = "unlabelled"

    def add(self, ev: Event) -> Event:
        self.events.append(ev)
        self.label.event_ids.append(ev["eventID"])
        self.label.phases.setdefault(self.phase, []).append(ev["eventID"])
        return ev

    def finish(self) -> tuple[list[Event], Label]:
        times = sorted(e["eventTime"] for e in self.events)
        self.label.start, self.label.end = times[0], times[-1]
        return self.events, self.label


def leaked_key(w: World) -> tuple[list[Event], Label]:
    """Scenario 1: svc-legacy-deploy's long-term key leaks and is used from outside."""
    label = Label(
        id="leaked-iam-user-key",
        name="Leaked IAM user access key",
        description=(
            "The long-term key AKIAIOSFODNN7EXAMPLE of svc-legacy-deploy (a Jenkins user with too many "
            "permissions) is pushed to a public repository. An attacker on a Kali VPS uses it for recon across "
            "every region, mints a key for the admin alice, assumes AcmeAdminRole and makes it trust an "
            "external account, gives itself AdministratorAccess (directly and through a Lambda that passes an "
            "over-privileged role), creates a backdoor user with console access, steals finance data, makes "
            "the bucket public and finally tries to blind CloudTrail. The account trail is stopped and "
            "deleted, but the organisation trail keeps recording, which is why the end of the attack is "
            "still visible."
        ),
        expected_techniques=[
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
        ],
    )
    r = Recorder(label)
    rng, ids = w.rng, w.ids
    ip1, ip2 = "203.0.113.66", "203.0.113.67"
    label.attacker_ips = [ip1, ip2]
    victim = w.legacy
    k0 = victim.with_key(victim.keys[0])
    label.compromised = [victim.arn]
    label.access_keys.append(victim.keys[0])
    t = w.day(3) + timedelta(hours=2, minutes=13, seconds=rng.randint(0, 50))

    def step(seconds: tuple[float, float] = (1.5, 9.0)) -> datetime:
        nonlocal t
        t += timedelta(seconds=rng.uniform(*seconds))
        return t

    def call(
        actor: Actor,
        source: str,
        name: str,
        *,
        req: dict[str, Any] | None = None,
        resp: dict[str, Any] | None = None,
        denied: str | None = None,
        region: str = "us-east-1",
        ip: str = ip1,
    ) -> Event:
        err = None
        if denied:
            arn = actor.identity().get("arn", "")
            err = access_denied(arn, denied, ec2=source.startswith("ec2"))
        return r.add(
            w.call(step(), actor, source, name, ip=ip, ua=UA_KALI, req=req, resp=resp, region=region, error=err)
        )

    # --- recon: who am I, what can I do, what is here
    r.phase = "recon"
    call(k0, "sts.amazonaws.com", "GetCallerIdentity")
    recon: list[tuple[str, str, str | None, str]] = [
        ("iam.amazonaws.com", "ListUsers", None, "us-east-1"),
        ("iam.amazonaws.com", "ListRoles", None, "us-east-1"),
        ("iam.amazonaws.com", "ListAttachedUserPolicies", None, "us-east-1"),
        ("iam.amazonaws.com", "ListUserPolicies", None, "us-east-1"),
        ("iam.amazonaws.com", "GetAccountAuthorizationDetails", "iam:GetAccountAuthorizationDetails", "us-east-1"),
        ("iam.amazonaws.com", "ListGroupsForUser", None, "us-east-1"),
        ("iam.amazonaws.com", "ListPolicies", None, "us-east-1"),
        ("organizations.amazonaws.com", "DescribeOrganization", "organizations:DescribeOrganization", "us-east-1"),
        ("s3.amazonaws.com", "ListBuckets", None, "us-east-1"),
        ("lambda.amazonaws.com", "ListFunctions20150331", None, HOME_REGION),
        ("secretsmanager.amazonaws.com", "ListSecrets", "secretsmanager:ListSecrets", HOME_REGION),
        ("guardduty.amazonaws.com", "ListDetectors", "guardduty:ListDetectors", HOME_REGION),
        ("cloudtrail.amazonaws.com", "DescribeTrails", None, HOME_REGION),
        ("rds.amazonaws.com", "DescribeDBInstances", "rds:DescribeDBInstances", HOME_REGION),
        ("ce.amazonaws.com", "GetCostAndUsage", "ce:GetCostAndUsage", "us-east-1"),
        ("kms.amazonaws.com", "ListKeys", "kms:ListKeys", HOME_REGION),
        ("dynamodb.amazonaws.com", "ListTables", "dynamodb:ListTables", HOME_REGION),
    ]
    for source, name, denied, region in recon:
        req = {"userName": victim.name} if "User" in name and name != "ListUsers" else None
        call(k0, source, name, req=req, denied=denied, region=region)
    for region in ALL_REGIONS:
        allowed = region in {"eu-west-1", "us-east-1"}
        call(
            k0,
            "ec2.amazonaws.com",
            "DescribeInstances",
            req={"instancesSet": {}, "filterSet": {}},
            denied=None if allowed else "ec2:DescribeInstances",
            region=region,
        )
        call(
            k0,
            "ec2.amazonaws.com",
            "DescribeSecurityGroups",
            req={"securityGroupSet": {}, "filterSet": {}},
            denied=None if allowed else "ec2:DescribeSecurityGroups",
            region=region,
        )

    # --- privilege escalation
    r.phase = "privilege-escalation"
    step((60, 180))
    alice = w.alice
    k1 = ids.access_key()
    label.access_keys.append(k1)
    call(
        k0,
        "iam.amazonaws.com",
        "CreateAccessKey",
        req={"userName": alice.name},
        resp={"accessKey": {"accessKeyId": k1, "status": "Active", "userName": alice.name, "createDate": iso(t)}},
    )
    label.created_access_keys.append(k1)
    alice_k1 = alice.with_key(k1)
    call(alice_k1, "sts.amazonaws.com", "GetCallerIdentity")
    # The leaked user may assume the admin role (its trust policy trusts the whole account).
    step()
    ar_ev, admin = w.assume_role(t, k0, w.admin_role, "legacy-deploy", ip=ip1, ua=UA_KALI)
    r.add(ar_ev)
    label.role_sessions.append(
        {"access_key": admin.key, "arn": admin.arn, "role": w.admin_role.arn, "session": "legacy-deploy"}
    )
    call(admin, "sts.amazonaws.com", "GetCallerIdentity")
    trust = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::'
        + ACCOUNT_ID
        + ':root","arn:aws:iam::'
        + EXTERNAL_ACCOUNT
        + ':root"]},"Action":"sts:AssumeRole"}]}'
    )
    ev = call(
        admin,
        "iam.amazonaws.com",
        "UpdateAssumeRolePolicy",
        req={"roleName": w.admin_role.name, "policyDocument": trust},
    )
    label.privilege_changes.append(ev["eventID"])
    ev = call(
        alice_k1, "iam.amazonaws.com", "AttachUserPolicy", req={"userName": victim.name, "policyArn": ADMIN_POLICY}
    )
    label.privilege_changes.append(ev["eventID"])
    fn = "sys-maintenance-update"
    fn_arn = f"arn:aws:lambda:{HOME_REGION}:{ACCOUNT_ID}:function:{fn}"
    call(k0, "iam.amazonaws.com", "GetRole", req={"roleName": w.lambda_admin_role.name})
    call(
        k0,
        "lambda.amazonaws.com",
        "CreateFunction20150331",
        region=HOME_REGION,
        req={
            "functionName": fn,
            "runtime": "python3.12",
            "role": w.lambda_admin_role.arn,
            "handler": "lambda_function.lambda_handler",
            "code": {},
            "timeout": 60,
            "publish": True,
        },
        resp={
            "functionName": fn,
            "functionArn": fn_arn,
            "runtime": "python3.12",
            "role": w.lambda_admin_role.arn,
            "handler": "lambda_function.lambda_handler",
            "state": "Pending",
        },
    )
    # The function runs once (Invoke is a data event and not in this trail) and uses its role.
    step((20, 40))
    lam_ev, lam_sess = w.assume_role(
        t,
        AWSService("lambda.amazonaws.com"),
        w.lambda_admin_role,
        fn,
        ip="lambda.amazonaws.com",
        ua="lambda.amazonaws.com",
    )
    r.add(lam_ev)
    lam_ip = "192.0.2.210"
    label.role_sessions.append(
        {"access_key": lam_sess.key, "arn": lam_sess.arn, "role": w.lambda_admin_role.arn, "session": fn}
    )
    lam = r.add(
        w.call(
            step(),
            lam_sess,
            "iam.amazonaws.com",
            "PutUserPolicy",
            ip=lam_ip,
            ua=UA_STOLEN_BOTO,
            req={
                "userName": victim.name,
                "policyName": "maintenance",
                "policyDocument": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
                '"Action":"*","Resource":"*"}]}',
            },
        )
    )
    label.privilege_changes.append(lam["eventID"])
    label.created_identities.append(f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/{w.lambda_admin_role.name}/{fn}")

    # --- persistence: a backdoor user with a password and two keys
    r.phase = "persistence"
    step((90, 240))
    backdoor = IAMUser("backup-svc-2", ids.unique_id("AIDA"))
    label.created_identities.append(backdoor.arn)
    label.created_users.append(backdoor.name)
    call(
        alice_k1,
        "iam.amazonaws.com",
        "CreateUser",
        req={"userName": backdoor.name},
        resp={
            "user": {
                "path": "/",
                "userName": backdoor.name,
                "userId": backdoor.principal_id,
                "arn": backdoor.arn,
                "createDate": iso(t),
            }
        },
    )
    ev = call(
        alice_k1, "iam.amazonaws.com", "AttachUserPolicy", req={"userName": backdoor.name, "policyArn": ADMIN_POLICY}
    )
    label.privilege_changes.append(ev["eventID"])
    call(
        alice_k1,
        "iam.amazonaws.com",
        "CreateLoginProfile",
        req={"userName": backdoor.name, "passwordResetRequired": False},
        resp={"loginProfile": {"userName": backdoor.name, "createDate": iso(t), "passwordResetRequired": False}},
    )
    k2, k3 = ids.access_key(), ids.access_key()
    for k in (k2, k3):
        call(
            alice_k1,
            "iam.amazonaws.com",
            "CreateAccessKey",
            req={"userName": backdoor.name},
            resp={"accessKey": {"accessKeyId": k, "status": "Active", "userName": backdoor.name, "createDate": iso(t)}},
        )
        backdoor.keys.append(k)
        label.access_keys.append(k)
        label.created_access_keys.append(k)
    k2c = backdoor.with_key(k2)

    # --- exfiltration from a second VPS address with the backdoor key
    r.phase = "exfiltration"
    step((300, 600))
    call(k2c, "sts.amazonaws.com", "GetCallerIdentity", ip=ip2)
    call(k2c, "s3.amazonaws.com", "ListBuckets", req={"Host": "s3.amazonaws.com"}, ip=ip2)
    r.add(
        w.call(
            step(),
            k2c,
            "s3.amazonaws.com",
            "ListObjects",
            ip=ip2,
            ua=UA_KALI,
            region=HOME_REGION,
            req={
                "bucketName": SENSITIVE_BUCKET,
                "Host": f"{SENSITIVE_BUCKET}.s3.{HOME_REGION}.amazonaws.com",
                "prefix": "",
                "encoding-type": "url",
            },
        )
    )
    for i in range(rng.randint(140, 180)):
        folder = rng.choice(["monthly/2026-09", "monthly/2026-08", "payroll/2026", "daily/2026-10-05"])
        r.add(
            w.s3_object(
                step((0.2, 1.4)),
                k2c,
                "GetObject",
                SENSITIVE_BUCKET,
                f"{folder}/part-{i:04d}.parquet",
                ip=ip2,
                ua=UA_KALI.format(command="s3.cp"),
                size=rng.randint(100_000, 9_000_000),
            )
        )
    host = f"{SENSITIVE_BUCKET}.s3.{HOME_REGION}.amazonaws.com"
    call(
        k2c,
        "s3.amazonaws.com",
        "DeletePublicAccessBlock",
        region=HOME_REGION,
        ip=ip2,
        req={"bucketName": SENSITIVE_BUCKET, "Host": host, "publicAccessBlock": ""},
    )
    call(
        k2c,
        "s3.amazonaws.com",
        "PutBucketPolicy",
        region=HOME_REGION,
        ip=ip2,
        req={
            "bucketName": SENSITIVE_BUCKET,
            "Host": host,
            "policy": "",
            "bucketPolicy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PublicRead",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": f"arn:aws:s3:::{SENSITIVE_BUCKET}/*",
                    }
                ],
            },
        },
    )

    # --- defense evasion: blind the account trail
    r.phase = "defense-evasion"
    step((30, 90))
    call(
        k2c,
        "cloudtrail.amazonaws.com",
        "PutEventSelectors",
        region=HOME_REGION,
        ip=ip2,
        req={
            "trailName": TRAIL_NAME,
            "eventSelectors": [
                {
                    "readWriteType": "ReadOnly",
                    "includeManagementEvents": False,
                    "dataResources": [],
                    "excludeManagementEventSources": [],
                }
            ],
        },
        resp={
            "trailARN": TRAIL_ARN,
            "eventSelectors": [{"readWriteType": "ReadOnly", "includeManagementEvents": False}],
        },
    )
    call(k2c, "cloudtrail.amazonaws.com", "StopLogging", region=HOME_REGION, ip=ip2, req={"name": TRAIL_ARN})
    call(k2c, "cloudtrail.amazonaws.com", "DeleteTrail", region=HOME_REGION, ip=ip2, req={"name": TRAIL_ARN})
    return r.finish()


def imds_theft(w: World) -> tuple[list[Event], Label]:
    """Scenario 2: SSRF on web-prod-1 (IMDSv1) leaks the instance role's credentials."""
    label = Label(
        id="ec2-imds-credential-theft",
        name="EC2 instance credentials stolen through IMDS",
        description=(
            "web-prod-1 still allows IMDSv1. An SSRF bug lets an attacker read the instance role's "
            "temporary credentials from 169.254.169.254 and use them from their own server. The "
            "instance keeps using the same credentials from its private IP at the same time, which is the "
            "tell: one session, two places."
        ),
        expected_techniques=["T1552.005", "T1078.004", "T1530", "T1555.006"],
    )
    r = Recorder(label)
    rng = w.rng
    inst = w.instances[0]
    ip = "203.0.113.140"
    label.attacker_ips = [ip]
    # The credentials the instance got at the most recent 6-hourly refresh before the theft.
    t = w.day(4) + timedelta(hours=14, minutes=rng.randint(0, 20))
    session = RoleSession(
        w.webapp_role,
        inst.instance_id,
        w.ids.access_key(temporary=True),
        t - timedelta(minutes=35),
        ec2_role_delivery=inst.imds_version,
    )
    label.compromised = [session.arn]
    label.access_keys = [session.key]
    r.phase = "credential-access"
    # The instance's own use of this exact session, so the key is seen from both places.
    benign = [
        w.call(
            t - timedelta(minutes=30 - 5 * i),
            session,
            "ssm.amazonaws.com",
            "UpdateInstanceInformation",
            ip=inst.private_ip,
            ua="aws-sdk-go/1.54.20 (go1.22.5; linux; amd64) amazon-ssm-agent/3.3.859.0",
            req={"instanceId": inst.instance_id, "agentStatus": "Active"},
        )
        for i in range(10)
    ]

    def call(
        source: str,
        name: str,
        *,
        req: dict[str, Any] | None = None,
        denied: str | None = None,
        region: str = HOME_REGION,
    ) -> Event:
        nonlocal t
        t += timedelta(seconds=rng.uniform(2, 15))
        err = access_denied(session.arn, denied, ec2=source.startswith("ec2")) if denied else None
        return r.add(w.call(t, session, source, name, ip=ip, ua=UA_STOLEN_BOTO, req=req, region=region, error=err))

    call("sts.amazonaws.com", "GetCallerIdentity")
    r.phase = "discovery"
    call(
        "iam.amazonaws.com",
        "ListAttachedRolePolicies",
        req={"roleName": w.webapp_role.name},
        denied="iam:ListAttachedRolePolicies",
        region="us-east-1",
    )
    call("s3.amazonaws.com", "ListBuckets", req={"Host": "s3.amazonaws.com"}, region="us-east-1")
    call("ec2.amazonaws.com", "DescribeInstances", req={"instancesSet": {}, "filterSet": {}})
    call("secretsmanager.amazonaws.com", "ListSecrets", denied="secretsmanager:ListSecrets")
    call("ssm.amazonaws.com", "DescribeParameters", denied="ssm:DescribeParameters")
    r.phase = "collection"
    call("secretsmanager.amazonaws.com", "GetSecretValue", req={"secretId": "prod/webapp/db"})
    for i in range(rng.randint(6, 12)):
        t += timedelta(seconds=rng.uniform(1, 6))
        name = ["settings", "secrets", "keys"][i % 3]
        r.add(
            w.s3_object(
                t,
                session,
                "GetObject",
                "acme-app-config",
                f"webapp/{name}-{i}.json",
                ip=ip,
                ua=UA_STOLEN_BOTO,
                size=rng.randint(1000, 20_000),
            )
        )
    events, lab = r.finish()
    # The instance's legitimate calls belong to the dataset but are not attacker events.
    return events + benign, lab


def root_no_mfa(w: World) -> tuple[list[Event], Label]:
    """Scenario 3: someone logs in as root without MFA on a Saturday night and changes IAM."""
    label = Label(
        id="root-console-login-no-mfa",
        name="Root console login without MFA, then IAM changes",
        description=(
            "On Saturday night someone signs in to the console as root, without MFA, from an address "
            "never seen before (two failed attempts first). They create an admin user with a password and "
            "an access key, and switch off alice's MFA device."
        ),
        expected_techniques=["T1078.004", "T1136.003", "T1098.001", "T1098.003", "T1556.006"],
    )
    r = Recorder(label)
    rng, ids = w.rng, w.ids
    ip = "203.0.113.200"
    label.attacker_ips = [ip]
    label.compromised = [f"arn:aws:iam::{ACCOUNT_ID}:root"]
    t = w.day(5) + timedelta(hours=21, minutes=40 + rng.randint(0, 9))
    add = {
        "LoginTo": "https://console.aws.amazon.com/console/home?state=hashArgs%23&isauthcode=true",
        "MobileVersion": "No",
        "MFAUsed": "No",
    }
    r.phase = "initial-access"
    for i in range(2):
        r.add(
            w.b.event(
                t + timedelta(seconds=15 * i),
                RootLogin(),
                "signin.amazonaws.com",
                "ConsoleLogin",
                region="us-east-1",
                ip=ip,
                ua=UA_CONSOLE,
                resp={"ConsoleLogin": "Failure"},
                error=("Failed authentication", "Failed authentication"),
                read_only=False,
                event_type="AwsConsoleSignIn",
                additional=dict(add),
                tls=False,
            )
        )
    t += timedelta(seconds=50)
    r.add(
        w.b.event(
            t,
            RootLogin(),
            "signin.amazonaws.com",
            "ConsoleLogin",
            region="us-east-1",
            ip=ip,
            ua=UA_CONSOLE,
            resp={"ConsoleLogin": "Success"},
            read_only=False,
            event_type="AwsConsoleSignIn",
            additional=dict(add),
            tls=False,
        )
    )
    root = RootCreds(ids.access_key(temporary=True), t, mfa=False)

    def call(source: str, name: str, *, req: dict[str, Any] | None = None, resp: dict[str, Any] | None = None) -> Event:
        nonlocal t
        t += timedelta(seconds=rng.uniform(8, 45))
        return r.add(w.call(t, root, source, name, ip=ip, ua=UA_CONSOLE, req=req, resp=resp, region="us-east-1"))

    r.phase = "discovery"
    call("iam.amazonaws.com", "GetAccountSummary")
    call("iam.amazonaws.com", "ListUsers", req={"maxItems": 100})
    call("iam.amazonaws.com", "ListMFADevices", req={"userName": "alice"})
    r.phase = "persistence"
    user = IAMUser("support-temp", ids.unique_id("AIDA"))
    label.created_identities.append(user.arn)
    label.created_users.append(user.name)
    call(
        "iam.amazonaws.com",
        "CreateUser",
        req={"userName": user.name},
        resp={
            "user": {
                "path": "/",
                "userName": user.name,
                "userId": user.principal_id,
                "arn": user.arn,
                "createDate": iso(t),
            }
        },
    )
    ev = call("iam.amazonaws.com", "AttachUserPolicy", req={"userName": user.name, "policyArn": ADMIN_POLICY})
    label.privilege_changes.append(ev["eventID"])
    call(
        "iam.amazonaws.com",
        "CreateLoginProfile",
        req={"userName": user.name, "passwordResetRequired": False},
        resp={"loginProfile": {"userName": user.name, "createDate": iso(t), "passwordResetRequired": False}},
    )
    key = ids.access_key()
    label.access_keys.append(key)
    label.created_access_keys.append(key)
    call(
        "iam.amazonaws.com",
        "CreateAccessKey",
        req={"userName": user.name},
        resp={"accessKey": {"accessKeyId": key, "status": "Active", "userName": user.name, "createDate": iso(t)}},
    )
    r.phase = "defense-evasion"
    call(
        "iam.amazonaws.com",
        "DeactivateMFADevice",
        req={"userName": "alice", "serialNumber": f"arn:aws:iam::{ACCOUNT_ID}:mfa/alice"},
    )
    return r.finish()


SCENARIOS: dict[str, Callable[[World], tuple[list[Event], Label]]] = {
    "leaked-key": leaked_key,
    "imds": imds_theft,
    "root": root_no_mfa,
}
