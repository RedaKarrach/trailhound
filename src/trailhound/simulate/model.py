"""Building blocks for synthetic CloudTrail records.

Records follow the documented CloudTrail record contents (eventVersion 1.11):
https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
and the userIdentity element:
https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html

All IP addresses come from the RFC 5737 documentation ranges so that no real host is
ever implicated:
  192.0.2.0/24     AWS-hosted egress (NAT gateways, Lambda, CI runners)
  198.51.100.0/24  the fictional company's offices and employees' homes
  203.0.113.0/24   attackers
10.0.0.0/16 is the VPC; S3 calls through the gateway endpoint show the private IP.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

ACCOUNT_ID = "111122223333"
EVENT_VERSION = "1.11"
_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

GLOBAL_SERVICES = {"iam", "sts", "signin", "organizations", "cloudfront", "route53"}

READ_PREFIXES = ("Get", "List", "Describe", "Head", "Lookup", "Search", "BatchGet", "Scan", "Query")
# STS calls that CloudTrail marks readOnly even though the name does not say so.
READ_ONLY_EXTRA = {"AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetSessionToken"}

S3_DATA_EVENTS = {
    "GetObject",
    "PutObject",
    "DeleteObject",
    "HeadObject",
    "ListObjects",
    "ListObjectsV2",
    "CopyObject",
    "GetObjectAcl",
}

UA_CONSOLE = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
)
UA_CONSOLE_MAC = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.6 Safari/605.1.15"
)
UA_CLI_MAC = (
    "aws-cli/2.17.43 md/awscrt#0.21.2 ua/2.0 os/macos#23.6.0 md/arch#arm64 lang/python#3.12.5 "
    "md/pyimpl#CPython cfg/retry-mode#standard md/installer#source md/prompt#off md/command#{command}"
)
UA_CLI_LINUX = (
    "aws-cli/2.17.20 md/awscrt#0.20.11 ua/2.0 os/linux#6.8.0-45-generic md/arch#x86_64 "
    "lang/python#3.11.9 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe "
    "md/distrib#ubuntu.24 md/prompt#off md/command#{command}"
)
UA_BOTO3 = (
    "Boto3/1.35.10 md/Botocore#1.35.10 ua/2.0 os/linux#5.10.225-213.878.amzn2.x86_64 md/arch#x86_64 "
    "lang/python#3.12.5 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.35.10"
)
UA_SSM_AGENT = "aws-sdk-go/1.54.20 (go1.22.5; linux; amd64) amazon-ssm-agent/3.3.859.0"
UA_TERRAFORM = (
    "APN/1.0 HashiCorp/1.0 Terraform/1.9.5 (+https://www.terraform.io) terraform-provider-aws/5.68.0 "
    "(+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.30.5 ua/2.1 os/linux "
    "lang/go#1.22.6 md/GOOS#linux md/GOARCH#amd64"
)
UA_GHA = (
    "aws-cli/2.18.0 md/awscrt#0.21.5 ua/2.0 os/linux#6.5.0-1025-azure md/arch#x86_64 lang/python#3.12.6 "
    "md/pyimpl#CPython exec-env/GitHubActions cfg/retry-mode#standard md/installer#exe "
    "md/distrib#ubuntu.22 md/prompt#off md/command#{command}"
)
UA_JENKINS = "aws-cli/1.33.12 Python/3.9.18 Linux/4.14.336-257.562.amzn2.x86_64 botocore/1.34.130"
UA_KALI = "aws-cli/2.15.30 Python/3.11.8 Linux/6.6.9-amd64 exe/x86_64.kali.2024 prompt/off command/{command}"
UA_STOLEN_BOTO = (
    "Boto3/1.34.69 md/Botocore#1.34.69 ua/2.0 os/linux#6.1.0-18-cloud-amd64 md/arch#x86_64 "
    "lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.69"
)


def is_read_only(event_name: str) -> bool:
    return event_name.startswith(READ_PREFIXES) or event_name in READ_ONLY_EXTRA


def cli_command(event_source: str, event_name: str) -> str:
    """aws-cli embeds the command it ran in the user agent, e.g. md/command#iam.list-users."""
    service = event_source.split(".", 1)[0]
    name = event_name
    for suffix in ("20150331v2", "20150331"):
        name = name.removesuffix(suffix)
    out = []
    for i, ch in enumerate(name):
        if ch.isupper() and i:
            out.append("-")
        out.append(ch.lower())
    return f"{service}.{''.join(out)}"


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def aws_date(t: datetime) -> str:
    """The human date format IAM/STS use inside responseElements, e.g. 'Oct 8, 2026, 3:13:44 AM'."""
    hour = t.hour % 12 or 12
    return f"{t:%b} {t.day}, {t.year}, {hour}:{t:%M:%S} {'AM' if t.hour < 12 else 'PM'}"


class Ids:
    """Deterministic identifiers drawn from a seeded RNG."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def uuid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def access_key(self, temporary: bool = False) -> str:
        return ("ASIA" if temporary else "AKIA") + "".join(self.rng.choices(_B32, k=16))

    def unique_id(self, prefix: str) -> str:
        return prefix + "".join(self.rng.choices(_ALNUM, k=17))

    def hex(self, n: int) -> str:
        return "".join(self.rng.choices("0123456789abcdef", k=n))

    def instance_id(self) -> str:
        return "i-" + self.hex(17)

    def s3_request_id(self) -> str:
        return "".join(self.rng.choices(_ALNUM, k=16))


class Actor(Protocol):
    console: bool

    def identity(self) -> dict[str, Any]: ...


@dataclass
class IAMUser:
    name: str
    principal_id: str
    keys: list[str] = field(default_factory=list)
    account: str = ACCOUNT_ID

    @property
    def arn(self) -> str:
        return f"arn:aws:iam::{self.account}:user/{self.name}"

    def with_key(self, key: str) -> UserCreds:
        return UserCreds(self, key, console=False)

    def console_session(self, key: str, created: datetime, mfa: bool) -> UserCreds:
        return UserCreds(self, key, console=True, created=created, mfa=mfa)


@dataclass
class UserCreds:
    user: IAMUser
    key: str
    console: bool = False
    created: datetime | None = None
    mfa: bool = False

    def identity(self) -> dict[str, Any]:
        ident: dict[str, Any] = {
            "type": "IAMUser",
            "principalId": self.user.principal_id,
            "arn": self.user.arn,
            "accountId": self.user.account,
            "accessKeyId": self.key,
            "userName": self.user.name,
        }
        if self.console and self.created is not None:
            ident["sessionContext"] = {
                "sessionIssuer": {},
                "webIdFederationData": {},
                "attributes": {"creationDate": iso(self.created), "mfaAuthenticated": str(self.mfa).lower()},
            }
        return ident


@dataclass
class Role:
    name: str
    role_id: str
    account: str = ACCOUNT_ID
    path: str = "/"

    @property
    def arn(self) -> str:
        return f"arn:aws:iam::{self.account}:role{self.path}{self.name}"


@dataclass
class RoleSession:
    role: Role
    session_name: str
    key: str
    created: datetime
    mfa: bool = False
    ec2_role_delivery: str | None = None
    source_identity: str | None = None
    console: bool = False
    invoked_by: str | None = None

    @property
    def arn(self) -> str:
        return f"arn:aws:sts::{self.role.account}:assumed-role/{self.role.name}/{self.session_name}"

    def identity(self) -> dict[str, Any]:
        ctx: dict[str, Any] = {
            "sessionIssuer": {
                "type": "Role",
                "principalId": self.role.role_id,
                "arn": self.role.arn,
                "accountId": self.role.account,
                "userName": self.role.name,
            },
            "webIdFederationData": {},
            "attributes": {"creationDate": iso(self.created), "mfaAuthenticated": str(self.mfa).lower()},
        }
        if self.ec2_role_delivery:
            ctx["ec2RoleDelivery"] = self.ec2_role_delivery
        if self.source_identity:
            ctx["sourceIdentity"] = self.source_identity
        ident: dict[str, Any] = {
            "type": "AssumedRole",
            "principalId": f"{self.role.role_id}:{self.session_name}",
            "arn": self.arn,
            "accountId": self.role.account,
            "accessKeyId": self.key,
            "sessionContext": ctx,
        }
        if self.invoked_by:
            ident["invokedBy"] = self.invoked_by
        return ident


@dataclass
class RootCreds:
    key: str
    created: datetime
    mfa: bool
    console: bool = True
    account: str = ACCOUNT_ID

    def identity(self) -> dict[str, Any]:
        ident: dict[str, Any] = {
            "type": "Root",
            "principalId": self.account,
            "arn": f"arn:aws:iam::{self.account}:root",
            "accountId": self.account,
            "accessKeyId": self.key,
        }
        if self.console:
            ident["sessionContext"] = {
                "sessionIssuer": {},
                "webIdFederationData": {},
                "attributes": {"creationDate": iso(self.created), "mfaAuthenticated": str(self.mfa).lower()},
            }
        return ident


@dataclass
class RootLogin:
    """userIdentity of a root ConsoleLogin event (no access key yet)."""

    console: bool = True
    account: str = ACCOUNT_ID

    def identity(self) -> dict[str, Any]:
        return {
            "type": "Root",
            "principalId": self.account,
            "arn": f"arn:aws:iam::{self.account}:root",
            "accountId": self.account,
            "accessKeyId": "",
        }


@dataclass
class UserLogin:
    """userIdentity of an IAM user ConsoleLogin event."""

    user: IAMUser
    console: bool = True

    def identity(self) -> dict[str, Any]:
        return {
            "type": "IAMUser",
            "principalId": self.user.principal_id,
            "arn": self.user.arn,
            "accountId": self.user.account,
            "accessKeyId": "",
            "userName": self.user.name,
        }


@dataclass
class AWSService:
    invoked_by: str
    console: bool = False

    def identity(self) -> dict[str, Any]:
        return {"type": "AWSService", "invokedBy": self.invoked_by}


@dataclass
class WebIdentity:
    provider: str
    subject: str
    audience: str = "sts.amazonaws.com"
    console: bool = False

    def identity(self) -> dict[str, Any]:
        return {
            "type": "WebIdentityUser",
            "principalId": f"{self.provider}:{self.audience}:{self.subject}",
            "userName": self.subject,
            "identityProvider": self.provider,
        }


class Builder:
    """Turns (time, actor, API call) into a CloudTrail record dict."""

    def __init__(self, ids: Ids, account: str = ACCOUNT_ID) -> None:
        self.ids = ids
        self.account = account

    def event(
        self,
        t: datetime,
        actor: Actor,
        source: str,
        name: str,
        *,
        region: str,
        ip: str,
        ua: str,
        req: dict[str, Any] | None = None,
        resp: dict[str, Any] | None = None,
        error: tuple[str, str] | None = None,
        read_only: bool | None = None,
        event_type: str = "AwsApiCall",
        additional: dict[str, Any] | None = None,
        resources: list[dict[str, str]] | None = None,
        vpce: str | None = None,
        tls: bool = True,
    ) -> dict[str, Any]:
        service = source.split(".", 1)[0]
        if service in GLOBAL_SERVICES:
            region = "us-east-1"
        if "{command}" in ua:
            ua = ua.format(command=cli_command(source, name))
        rec: dict[str, Any] = {
            "eventVersion": EVENT_VERSION,
            "userIdentity": actor.identity(),
            "eventTime": iso(t),
            "eventSource": source,
            "eventName": name,
            "awsRegion": region,
            "sourceIPAddress": ip,
            "userAgent": ua,
        }
        if error:
            rec["errorCode"], rec["errorMessage"] = error
        rec["requestParameters"] = req
        rec["responseElements"] = resp
        if additional is not None:
            rec["additionalEventData"] = additional
        rec["requestID"] = self.ids.s3_request_id() if service == "s3" else self.ids.uuid()
        rec["eventID"] = self.ids.uuid()
        rec["readOnly"] = is_read_only(name) if read_only is None else read_only
        if resources:
            rec["resources"] = resources
        rec["eventType"] = event_type
        data_event = service == "s3" and name in S3_DATA_EVENTS
        if not data_event:
            rec["managementEvent"] = True
        rec["recipientAccountId"] = self.account
        if vpce:
            rec["vpcEndpointId"] = vpce
            rec["vpcEndpointAccountId"] = self.account
        rec["eventCategory"] = "Data" if data_event else "Management"
        if tls and event_type == "AwsApiCall" and not ip.endswith(".amazonaws.com") and ip != "AWS Internal":
            host = f"{service}.amazonaws.com" if service in GLOBAL_SERVICES else f"{service}.{region}.amazonaws.com"
            rec["tlsDetails"] = {
                "tlsVersion": "TLSv1.3",
                "cipherSuite": "TLS_AES_128_GCM_SHA256",
                "clientProvidedHostHeader": host,
            }
        if actor.console and event_type == "AwsApiCall":
            rec["sessionCredentialFromConsole"] = "true"
        return rec


def access_denied(principal_arn: str, action: str, resource: str = "*", ec2: bool = False) -> tuple[str, str]:
    if ec2:
        return (
            "Client.UnauthorizedOperation",
            "You are not authorized to perform this operation. "
            f"User: {principal_arn} is not authorized to perform: {action} "
            "because no identity-based policy allows the action",
        )
    return (
        "AccessDenied",
        f"User: {principal_arn} is not authorized to perform: {action} on resource: "
        f"{resource} because no identity-based policy allows the {action} action",
    )
