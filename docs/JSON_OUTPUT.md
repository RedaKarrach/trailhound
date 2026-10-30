# JSON output (schema 1.0)

**[▶ Live demo](https://redakarrach.github.io/trailhound/)** · [sample report](https://redakarrach.github.io/trailhound/report.html) · [README](../README.md) · companion to [keyleak](https://github.com/RedaKarrach/keyleak)

`trailhound investigate` writes `cases/<case>/report.json`, and `trailhound report --json FILE` writes the
same document. It is meant to be consumed by other tools (keyleak, SOAR playbooks such as Shuffle, case
managers such as TheHive). The contract:

- `schema_version` is `"1.0"`. Fields are only added within 1.x; renames or removals bump the major version.
- Timestamps are ISO 8601 UTC strings ending in `Z`.
- Every list is present (possibly empty); optional scalars are `null`, never missing.
- Confidence values are `high`, `medium` or `low`. Severities are `info`, `low`, `medium`, `high`, `critical`.

## Top level

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | `"1.0"` |
| `title`, `case_id`, `note` | string | `case_id` is `TH-` + 6 hex characters, stable for the same seeds and data |
| `verdict` | string | `Likely compromise` / `Suspicious activity` / `Weak signals only` / `No findings` (heuristic: worst severity among findings in scope) |
| `worst_severity` | string or null | |
| `generator`, `generated_at` | string | |
| `dataset` | object | `events`, `first`, `last`, `identities`, `files`, `failed` |
| `summary` | object | `findings`, `findings_in_scope`, `by_severity`, `top_identities[]`, `tactics[]`, `killchain[]` (`tactic`, `count`, `techniques[]`, `first_seen`, `worst`), `techniques[]` (`id`, `name`, `url`) |
| `findings[]` | object | see below; all findings in the case |
| `investigation` | object or null | null when the report has no seed |
| `iocs` | object | `ip[]`, `access_key[]` (`value`, `events`), `user_agent[]` (`value`, `count`), `created[]` |
| `checklist[]` | object | `phase` (`revoke`, `eradicate`, `review`, `recover`, `lessons`), `text`, `command` |
| `logging` | object | `tampering[]` and `gaps[]`, both findings |
| `timeline` | object | data for the HTML timeline |
| `rules` | object | rule id → `title`, `references`, `false_positives` |

## Finding

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | stable hash of rule, group and first time |
| `rule_id`, `title`, `severity`, `description`, `source` | string | `source` is `native` or `sigma` |
| `techniques[]` | object | `id`, `name`, `url` (MITRE ATT&CK) |
| `tactics[]` | string | |
| `group` | string | what the rule grouped by (an actor ARN, a key, an IP, `key -> new IP` ...) |
| `first_seen`, `last_seen` | string | |
| `event_count`, `failed_count` | int | |
| `actors[]`, `source_ips[]`, `access_keys[]` | string | |
| `event_ids[]` | string | CloudTrail `eventID`s (first 500) |

Logging gaps are findings with `rule_id` `TH-GAP`.

## `investigation`

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `"trailhound-investigation"` |
| `seeds[]` | string | e.g. `key AKIAIOSFODNN7EXAMPLE` |
| `max_depth`, `window` | | |
| `summary` | object | `events`, `success`, `failed`, `first_seen`, `last_seen`, `identities`, `access_keys`, `source_ips`, `leads`, `findings`, `techniques[]`, `revoke_items`, `correlated`, `logging_events`, `logging_gaps` |
| `leads[]` | object | the trail, see below |
| `skipped_leads[]` | object | `lead`, `via`, `reason` (depth limit) |
| `correlated[]` | object | `actor`, `access_keys[]`, `source_ip`, `user_agent`, `events`, `first`, `last`, `confidence` (`low`), `reason`. Never merged into the scope. |
| `privilege_changes[]` | object | `event`, `event_id`, `time`, `by`, `by_key`, `target_kind` (`user`/`role`/`group`), `target`, `policy`, `confidence` |
| `revoke[]` | object | see below |
| `logging` | object | `events[]` (`event`, `event_id`, `time`, `by`, `success`, `trail`), `gaps[]` (findings) |
| `actions[]` | object | `event_source`, `event_name`, `count`, `success`, `denied`, `errors{}`, `first`, `last` |
| `resources[]` | object | `type`, `name`, `actions{}`, `success`, `denied`, `first`, `last`, `objects_read` |
| `source_ips[]`, `user_agents[]`, `identities[]` | object | `value`, `count`, `failed`, `first`, `last` |
| `access_keys[]` | object | same, plus `confidence` and `origin[]` (chain of `key_id`, `kind`, `identity_arn`, `issued_by_event`, `issued_by`, `parent_key`, `issued_at`) |
| `created[]` | object | `type`, `name`, `event`, `event_id`, `time`, `by`, plus `owner` / `target` / `role` / `action` when relevant |
| `findings[]` | object | findings that include at least one event of the scope |
| `graph` | object | Cytoscape elements: `nodes[].data` (`id`, `label`, `kind`, ...), `edges[].data` (`source`, `target`, `kind`, `confidence`, `label`, `actions{}`, `success`, `failed`, `first`, `last`) |
| `timeline[]` | object | the scope's events (first 5,000): `event_id`, `time`, `source`, `name`, `region`, `source_ip`, `actor`, `access_key_id`, `success`, `error_code`, `lead`, `request` |
| `timeline_truncated` | bool | |

### Lead

| Field | Meaning |
| --- | --- |
| `lead`, `kind`, `value` | `kind` is `access_key`, `user`, `principal` or `ip` |
| `depth`, `parent` | hops from the seed, and the lead it came from |
| `via`, `via_event_id` | the event that created or issued it (`CreateAccessKey for alice`, `AssumeRole arn:...`) |
| `confidence` | `high` (seed, or a logged credential issuance), `medium` (identity created by the attacker), from the pivot rules |
| `role_arn`, `session_name` | for temporary credentials and role sessions |
| `since` | events before this time are not attributed to the lead |
| `event_count`, `failed_count`, `first_seen`, `last_seen`, `pivots[]` | |

### Revoke item

| Field | Meaning |
| --- | --- |
| `kind` | `access-key`, `role-sessions`, `session-token`, `iam-user`, `login-profile`, `privilege-change`, `lambda-function`, `bucket-policy`, `public-access-block`, `trail-StopLogging` / `trail-DeleteTrail` / `trail-PutEventSelectors`, `mfa` |
| `target` | key ID, role name, user name, ... |
| `action` | plain-language instruction |
| `command` | the AWS CLI command(s) to do it; placeholders in `<angle brackets>` |
| `confidence`, `why`, `event_id` | |

## Example: pulling the revoke list with jq

```bash
jq -r '.investigation.revoke[] | "\(.confidence)\t\(.action)"' cases/default/report.json
```
