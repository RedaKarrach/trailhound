# Writing rules

**[▶ Live demo](https://redakarrach.github.io/trailhound/)** · [sample report](https://redakarrach.github.io/trailhound/report.html) · [README](../README.md) · companion to [keyleak](https://github.com/RedaKarrach/keyleak)

Rules are YAML files. The built-in ones live in `src/trailhound/rules/` (several rules per file, separated by
`---`); your own can live anywhere and are loaded with `--rules path/`. Sigma rules work too (`--sigma`), see
[SIGMA.md](SIGMA.md).

## A minimal rule

```yaml
id: ACME-001
title: Access key created for another IAM user
severity: high                # info | low | medium | high | critical
description: >
  CreateAccessKey was called for a user other than the caller.
attack: [T1098.001]           # ATT&CK technique IDs; tactics are derived from them
references:
  - https://attack.mitre.org/techniques/T1098/001/
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
    success: 'true'
  condition: selection
where: "json_extract_string(request_parameters, '$.userName') IS DISTINCT FROM ui_user_name"
false_positives:
  - Administrators onboarding a new user.
remediation:
  - Deactivate keys nobody asked for.
```

`detection` is Sigma syntax: maps are AND, lists are OR, `*`/`?` are wildcards, modifiers go after `|`
(`contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `exists`, `fieldref`, `lt/lte/gt/gte`, `cased`).
Field names are CloudTrail's own, dotted for nesting. TrailHound adds a few derived fields:

| Field | Meaning |
| --- | --- |
| `success` | `'true'` / `'false'`: no error code (and console logins that succeeded) |
| `actor` | user ARN, assumed-role session ARN, root ARN or AWS service |
| `principal` | the long-lived identity (the role, for a role session) |
| `principalName` | short name, e.g. `alice` or `WebAppInstanceRole/i-0abc...` |
| `uaFamily` | user agent without aws-cli's `md/command#...` suffix |
| `isAwsSource` | `'true'` when the call came from an AWS service |

## `where`: plain SQL for what Sigma cannot say

`where` is ANDed to the compiled detection. It sees the `events` columns (see ARCHITECTURE.md) and can
query other tables, e.g. TH-025 uses
`access_key_id IN (SELECT key_id FROM credentials WHERE issued_by = 'lambda.amazonaws.com')`.
Because it is raw SQL, treat rule files with `where` as code and only load ones you trust.

## Grouping and clustering

Matches are grouped by `group_by` (default `[actor]`; any field names) and split into separate findings when
two consecutive matches are more than `cluster_gap` apart (default `1h`).

## Aggregations

Burst: at least `min_count` matches with no pause longer than `window`, optionally with
`min_distinct.count` distinct values of `min_distinct.field`:

```yaml
group_by: [userIdentity.accessKeyId]
aggregate:
  type: burst
  window: 5m
  min_count: 20
  min_distinct: {field: eventName, count: 10}
```

New value: flag events whose `field` value is new for the group after a learning period measured from the
first event in the dataset. Groups that did not exist during learning are ignored (new identities are other
rules' job):

```yaml
group_by: [userIdentity.accessKeyId]
aggregate:
  type: new_value
  field: sourceIPAddress
  learning: 48h
```

## Checking a rule

```bash
trailhound rules list --rules my-rules/        # loads and validates
trailhound rules test --rules my-rules/        # fires on the simulated attacks? noisy on the clean week?
trailhound simulate --case rules-dev && trailhound hunt --case rules-dev --rules my-rules/
python scripts/evaluate.py                     # TP / FP per rule over several seeds
```

Add the expected behaviour to `tests/test_detection.py` when you add a built-in rule, and regenerate the
catalog with `trailhound rules catalog --out docs/RULES.md`.
