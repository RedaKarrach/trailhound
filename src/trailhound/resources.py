"""Pull the AWS resources an event touched out of requestParameters and resources[]."""

from __future__ import annotations

import json
from typing import Any

# requestParameters key -> resource type, per event source (None = any source).
_KEYS: list[tuple[str | None, str, str]] = [
    ("s3.amazonaws.com", "bucketName", "s3-bucket"),
    ("iam.amazonaws.com", "userName", "iam-user"),
    ("iam.amazonaws.com", "roleName", "iam-role"),
    ("iam.amazonaws.com", "groupName", "iam-group"),
    ("iam.amazonaws.com", "policyArn", "iam-policy"),
    ("iam.amazonaws.com", "policyName", "inline-policy"),
    ("sts.amazonaws.com", "roleArn", "iam-role"),
    ("lambda.amazonaws.com", "functionName", "lambda-function"),
    ("lambda.amazonaws.com", "role", "iam-role"),
    ("cloudtrail.amazonaws.com", "name", "cloudtrail-trail"),
    ("cloudtrail.amazonaws.com", "trailName", "cloudtrail-trail"),
    ("secretsmanager.amazonaws.com", "secretId", "secret"),
    ("ssm.amazonaws.com", "name", "ssm-parameter"),
    ("kms.amazonaws.com", "keyId", "kms-key"),
    ("ec2.amazonaws.com", "groupId", "security-group"),
    ("ec2.amazonaws.com", "snapshotId", "ebs-snapshot"),
    ("ec2.amazonaws.com", "imageId", "ami"),
    ("cloudformation.amazonaws.com", "stackName", "cloudformation-stack"),
    ("dynamodb.amazonaws.com", "tableName", "dynamodb-table"),
    ("guardduty.amazonaws.com", "detectorId", "guardduty-detector"),
]
_ARN_TYPES = {
    "AWS::S3::Bucket": "s3-bucket",
    "AWS::IAM::Role": "iam-role",
    "AWS::KMS::Key": "kms-key",
}


def _short(value: str, rtype: str) -> str:
    if rtype in {"iam-role", "cloudtrail-trail"} and value.startswith("arn:"):
        return value.rsplit("/", 1)[-1]
    return value


def extract(event_source: str | None, req: Any, resources: Any) -> list[tuple[str, str]]:
    """Return (type, name) pairs. Accepts JSON strings or already-decoded values."""
    if isinstance(req, str):
        try:
            req = json.loads(req)
        except ValueError:
            req = None
    if isinstance(resources, str):
        try:
            resources = json.loads(resources)
        except ValueError:
            resources = None
    out: list[tuple[str, str]] = []
    if isinstance(req, dict):
        for source, key, rtype in _KEYS:
            if source not in (None, event_source):
                continue
            val = req.get(key)
            if isinstance(val, str) and val:
                out.append((rtype, _short(val, rtype)))
        inst = req.get("instancesSet") if event_source == "ec2.amazonaws.com" else None
        if isinstance(inst, dict):
            for item in inst.get("items", []) or []:
                if isinstance(item, dict) and item.get("instanceId"):
                    out.append(("ec2-instance", str(item["instanceId"])))
    if isinstance(resources, list):
        for r in resources:
            if not isinstance(r, dict):
                continue
            arn_type = _ARN_TYPES.get(str(r.get("type")))
            arn = r.get("ARN")
            if arn_type and isinstance(arn, str):
                name = arn.split(":::", 1)[-1] if arn_type == "s3-bucket" else _short(arn, arn_type)
                out.append((arn_type, name))
    seen: set[tuple[str, str]] = set()
    uniq = []
    for item in out:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq
