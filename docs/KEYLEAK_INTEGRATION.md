# keyleak → TrailHound handoff

**[▶ Live demo](https://redakarrach.github.io/trailhound/)** · [sample report](https://redakarrach.github.io/trailhound/report.html) · [README](../README.md) · companion to [keyleak](https://github.com/RedaKarrach/keyleak)

[keyleak](https://github.com/RedaKarrach/keyleak) and TrailHound answer the same question at two different
moments of an incident.

| | keyleak | TrailHound |
| --- | --- | --- |
| Runs against | the live account, through the AWS API (your own credentials) | log files on disk, no AWS access at all |
| Data | CloudTrail `LookupEvents` (event history): last 90 days, management events only | whatever you load: S3 trail archives (years), data events (S3 object reads), event-history exports |
| Strength | fast first look: what happened, what is still running (`sweep`), switch the key off (`contain`) | deep, repeatable forensics: full timeline, rules with ATT&CK, attack graph, reports for others |
| Pivot depth | default 3, stops at its limit and lists what it skipped | default 4, continues from keyleak's skipped leads |

So the usual flow is: **keyleak contains, TrailHound scopes.**

## What keyleak writes

keyleak 0.1.0 (read from its source, `src/keyleak/investigate.py`, `sweep.py`, `state.py`) writes JSON in
two places:

- `keyleak investigate <KEY> --json` prints the investigation to stdout.
- Every `investigate` / `sweep` run also saves it under `~/.keyleak/` (`KEYLEAK_HOME` overrides):
  `last_investigate.json`, `last_sweep.json`.

The fields TrailHound uses:

| keyleak field | Meaning | TrailHound uses it as |
| --- | --- | --- |
| `kind` | `"investigate"` or `"sweep"` | picks the parser |
| `root` `{kind, value}` | the reported key (`AccessKeyId`) or user (`Username`) | seed lead (`--access-key` / `--principal`) |
| `reports[].identity` | every identity keyleak investigated (the key, attacker-made users and keys) | extra seed leads |
| `skipped_pivots[].identity` | leads keyleak found but did not follow (depth limit), e.g. `"user backup-svc"` | extra seed leads: TrailHound follows them |
| `suspect_ips` | IPs of flagged events that are not AWS-internal | seed `--ip` leads (turn off with `--no-keyleak-ips`) |
| `verdict`, `lookback_days`, `window_start/end`, `first_flag_time` | context | printed as a note in the report |
| sweep `resources[]` with `kind` = `IAM user` / `IAM access key` | users and keys created after `--since` | seed leads |

Everything else (EC2 instances, Lambda functions from `sweep`) is not an identity, so it does not seed an
investigation. TrailHound does not use keyleak's timeline either: it re-reads the events from your logs, which
carry the full `requestParameters`/`responseElements` that keyleak's flattened events leave out.

## Using it

```bash
# 1. keyleak, on the live account, with your own credentials (never the leaked key)
keyleak investigate AKIAIOSFODNN7EXAMPLE --json > keyleak.json
keyleak contain AKIAIOSFODNN7EXAMPLE --confirm

# 2. copy the trail's S3 prefix locally (any tool; this is the AWS CLI)
aws s3 sync s3://my-trail-bucket/AWSLogs/111122223333/CloudTrail/ logs/

# 3. TrailHound, offline: follows the trail and writes cases/incident/report.html
trailhound ingest logs/ --case incident
trailhound investigate --case incident --from-keyleak keyleak.json
```

`--from-keyleak ~/.keyleak/last_investigate.json` works the same without the `--json` redirect, and
`--from-keyleak ~/.keyleak/last_sweep.json` seeds from the users and keys `sweep` found.

Without an S3 archive, TrailHound can fetch the same event history itself, read-only and with your own
credentials: `trailhound investigate --from-keyleak keyleak.json --live --profile my-admin`.

## Handoff back to keyleak and other tools

`cases/<case>/report.json` (documented in [JSON_OUTPUT.md](JSON_OUTPUT.md)) has a `revoke` list: every key,
role session, user and policy change to undo, with the AWS CLI command. Each attacker-created access key in it
can be passed to `keyleak contain <KEY> --confirm`:

```bash
jq -r '.investigation.revoke[] | select(.kind == "access-key") | .target' cases/incident/report.json
```

## Manual handoff

If you do not use keyleak, the handoff is just the identifiers it would have passed:

```bash
trailhound investigate --case incident --access-key AKIA... --access-key AKIA... --principal backup-svc --ip 203.0.113.66
```

## What is tested

`tests/test_investigate.py` builds a document with exactly keyleak's `Investigation.to_dict()` shape (root,
reports, skipped pivots at keyleak's depth limit, suspect IPs) and checks that TrailHound seeds from all of
them, continues past keyleak's depth limit, and recovers the same attacker events as a direct
`--access-key` investigation. A `sweep` document and malformed documents are tested too. Nothing in this
repository calls keyleak or AWS.

## Limits

- The handoff is one-way and file-based. keyleak's JSON has no version field; if its schema changes,
  `trailhound/keyleak.py` is the one place to update.
- keyleak's `known_ips` and `home_regions` are not used for tuning yet.
