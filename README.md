# TrailHound · [live demo](https://redakarrach.github.io/trailhound/)

TrailHound is a command-line tool that investigates AWS CloudTrail logs to show what an attacker did with a leaked access key.

![Terminal demo: trailhound simulate, then trailhound investigate --access-key AKIAIOSFODNN7EXAMPLE showing the trail, findings and revoke list](docs/assets/demo.gif)

## What it does

- You give it a leaked access key ID (never the secret) or a folder of CloudTrail logs.
- It follows the attacker's trail: every API call, the roles they assumed, the keys and users they created.
- It flags suspicious activity with detection rules mapped to MITRE ATT&CK.
- It generates one HTML report you open in a browser: timeline, attack graph, findings, and a list of everything to revoke.
- It runs offline on log files, or fetches logs itself with read-only AWS access.

## Where it fits

[keyleak](https://github.com/RedaKarrach/keyleak) detects and disables the leaked key; TrailHound then shows what the attacker did with it and what else must be revoked.

```
  leaked key ──► keyleak ──────► key disabled
                    │
                    ▼
                TrailHound ────► what the attacker did + everything else to revoke
```

## Try it in 1 minute

```bash
pip install git+https://github.com/RedaKarrach/trailhound
```

```bash
trailhound simulate
```

```bash
trailhound investigate --access-key AKIAIOSFODNN7EXAMPLE
```

Live demo: **https://redakarrach.github.io/trailhound/** (the full report is
[report.html](https://redakarrach.github.io/trailhound/report.html)).

![The HTML report: kill chain, timeline, attack graph and revoke list](docs/assets/report.gif)

---

## How it works, in one line

```
CloudTrail log files (JSON/.gz)  +  the key ID (AKIA…, not the secret)  →  TrailHound  →  report
```

| | What it is | Where you get it |
| --- | --- | --- |
| **CloudTrail log files** | AWS records every API call in your account (who, what, when, from where). A trail writes them to S3 as gzipped JSON. | Download the trail's S3 folder or the console's event-history export. No files? `--live` fetches them read-only, or `trailhound simulate` makes realistic ones. |
| **The key ID** | The public half of an access key, starting with `AKIA`. It is in every log line the key produced, so it is the search term. Never the secret. | GitHub's secret-scanning alert, AWS's "compromised key" email, [keyleak](https://github.com/RedaKarrach/keyleak), or the leaking commit. A user (`--principal`) or an IP (`--ip`) work too. |
| **TrailHound** | Loads the files into a local DuckDB case, runs ATT&CK-mapped rules, follows every key, role session and user the attacker created, and lists what must be undone. | Runs on your laptop, offline. |
| **The report** | One HTML file, plus Markdown, JSON (documented, versioned) and STIX 2.1. | `cases/<case>/report.html` |

The [landing page of the live demo](https://redakarrach.github.io/trailhound/) shows the same flow
interactively and steps through the demo investigation one hop at a time.

## Architecture

```mermaid
flowchart LR
    LOGS["CloudTrail files<br/>S3 export, event history, JSONL"] --> ING[ingest]
    SIM["trailhound simulate"] --> LOGS
    LIVE["--live: LookupEvents<br/>with your own read-only credentials"] --> ING
    ING --> DB[("case: DuckDB<br/>events, credentials, sessions")]
    RULES["YAML rules + Sigma"] --> HUNT[hunt]
    DB --> HUNT --> FIND[("findings,<br/>logging gaps")]
    KEY["key ID / principal / IP<br/>or keyleak JSON"] --> INV["investigate<br/>pivot rules + confidence"]
    DB --> INV
    FIND --> INV
    INV --> REV["revoke list"]
    INV --> GRAPH["attack graph"]
    REV --> REP["report"]
    GRAPH --> REP
    REP --> OUT["HTML · Markdown · JSON · STIX 2.1"]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## CLI reference

| Command | What it does |
| --- | --- |
| `trailhound simulate [DIR]` | Generate a week of CloudTrail logs with three labelled attacks and load them into the case (`--seed`, `--days`, `--scenarios`, `--format s3/jsonl/json/event-history`, `--target-events`, `--no-ingest`). |
| `trailhound ingest PATH...` | Load S3 exports (`.json.gz` with `Records`), console event-history downloads, `aws cloudtrail lookup-events` output and JSON Lines into a case (`--append`). |
| `trailhound hunt` | Run every rule over the case without a known seed, plus logging-gap detection (`--rules`, `--sigma`, `--min-severity`, `--gap 60m`, `--json`). |
| `trailhound investigate` | Blast radius from `--access-key`, `--principal` (user, ARN or `root`), `--ip` or `--from-keyleak FILE`; prints the trail, top findings and revoke list and writes `report.html/.md/.json` (`--depth`, `--since/--until`, `--correlation-window`, `--full`, `--json`). |
| `trailhound investigate --live` | Same, but fetch the events from AWS first (`--profile`, `--regions all\|list`, `--days`, `--trail-bucket s3://...`). |
| `trailhound report` | Re-write the reports, or write them elsewhere (`--html`, `--md`, `--json`, `--stix`). Reuses the case's last seeds. |
| `trailhound rules list` | The rules that would run (built-in, `--rules`, `--sigma`). |
| `trailhound rules test` | Run every rule on simulated attacks and on the same week without attacks; fails if a rule errors or an expected technique is missed. |
| `trailhound rules catalog` | Regenerate [docs/RULES.md](docs/RULES.md) from the YAML. |
| `trailhound sigma check/convert` | Which Sigma rules translate (and why not), or the SQL for one rule. |
| `trailhound sessions` | Reconstructed sessions (identity + IP + user agent, 30-minute gap). |
| `trailhound demo DIR` | Build the GitHub Pages demo (landing page + report). |

Every command takes `--case NAME` (default `default`, stored in `cases/NAME/`) or `--db FILE`.

## Scenarios the simulator injects

`trailhound simulate` writes a week of normal activity for a fictional company (people in the console and
CLI during office hours, CI/CD through GitHub OIDC and Terraform, EC2 instance roles, Lambda, AWS Config,
service events) and hides three attacks in it, each with a ground-truth label. Rules and techniques below
are what actually fired in the seed-42 run.

| Scenario | Rules fired | ATT&CK techniques |
| --- | --- | --- |
| **Leaked IAM user key** `AKIAIOSFODNN7EXAMPLE` used from a Kali VPS: recon in 17 regions, key minted for an admin, AssumeRole into an admin role and trust-policy backdoor, AdministratorAccess (directly and via a Lambda with a passed role), backdoor user with password and keys, finance-bucket download, bucket made public, CloudTrail stopped and deleted | TH-006, TH-007, TH-010, TH-011, TH-012, TH-013, TH-014, TH-020, TH-021, TH-022, TH-023, TH-024, TH-025, TH-027, TH-034, TH-035, TH-036, TH-040, TH-041, TH-042 | T1069.003, T1078.004, T1087.004, T1098, T1098.001, T1098.003, T1136.003, T1526, T1530, T1535, T1537, T1562.008, T1580, T1619, T1648 |
| **EC2 instance-role credentials stolen through IMDS** (SSRF on an IMDSv1 instance) and used from a server outside AWS while the instance keeps using them | TH-030, TH-031, TH-032, TH-033 | T1078.004, T1530, T1552.005, T1555.006 |
| **Root console login without MFA** on a Saturday night, then an admin user with password and key, and an MFA device switched off | TH-001, TH-002, TH-004, TH-020, TH-021, TH-022, TH-023, TH-026 | T1078.004, T1098.001, T1098.003, T1136.003, T1556.006 |

Every expected technique is detected for every scenario on three seeds ([docs/EVALUATION.md](docs/EVALUATION.md)),
and the tests check that the pivot finds every attacker-created key, user and role session in the ground truth.
Full rule list: [docs/RULES.md](docs/RULES.md).

## How tracking works

Starting from the seed, TrailHound applies these pivot rules recursively (breadth-first, with a visited set
and a depth limit, default 4):

| Rule | Follows | Confidence |
| --- | --- | --- |
| Seed | events whose `userIdentity.accessKeyId` is the key | high |
| Temporary credentials | `AssumeRole`, `AssumeRoleWithWebIdentity`, `AssumeRoleWithSAML`, `GetSessionToken`, `GetFederationToken` called by a tracked key → `responseElements.credentials.accessKeyId` (ASIA…), with role ARN and session name | high (logged issuance) |
| New access key | `CreateAccessKey` → `responseElements.accessKey.accessKeyId` | high (logged issuance) |
| New identity | `CreateUser`, `CreateLoginProfile`, `UpdateLoginProfile` → that user name, including its later `ConsoleLogin` events | medium (attacker-created) |
| Function role | `CreateFunction` passing a role → the role session named after the function (an addition, see DECISIONS) | medium |
| Privilege changes | `Attach*/Put*/Delete*` policies, `UpdateAssumeRolePolicy`, policy versions, group membership | recorded as edges |
| Weak correlation | other identities with the same source IP + user agent within `--correlation-window` (30 min) | low, listed but never merged |

A pivoted identity only owns events after the call that created it. Logging tampering (`StopLogging`,
`DeleteTrail`, `PutEventSelectors`) and unexplained silences in the logs are reported as findings, because
everything after them may be missing.

The result is a **revoke list**: every access key (leaked and attacker-made), role whose sessions must be
revoked, user to delete, policy or trust-policy change to undo, Lambda function, bucket policy and trail
setting, each with its confidence and the AWS CLI command. The JSON report is versioned and documented in
[docs/JSON_OUTPUT.md](docs/JSON_OUTPUT.md), so keyleak, Shuffle or TheHive can consume it.

## Live mode

```bash
pip install 'trailhound[live] @ git+https://github.com/RedaKarrach/trailhound'
```

```bash
trailhound investigate --access-key AKIA... --live --profile my-admin --regions all --days 90
```

- It never authenticates with the investigated key: it uses your own profile or environment and refuses to
  start if those credentials are one of the keys under investigation.
- It looks events up with `cloudtrail:LookupEvents` (by `AccessKeyId`, then by `Username` for created users)
  in every enabled region (`ec2:DescribeRegions`), with pagination and backoff on throttling, and fetches
  again for every new key or user the pivot rules find.
- `--trail-bucket s3://bucket/prefix` also reads the trail's S3 files, for history beyond 90 days and for
  data events.
- Everything is cached in the case with a fetch log (time, account, regions, API calls), so the investigation
  can be re-run offline.

Minimal read-only policy: [docs/IAM_POLICY.json](docs/IAM_POLICY.json). It allows `cloudtrail:LookupEvents`
and `ec2:DescribeRegions` (both only support `"Resource": "*"`) and `s3:ListBucket` / `s3:GetObject` on your
trail bucket only; replace `YOUR-TRAIL-BUCKET`, and add `kms:Decrypt` on the trail's key if the logs are
SSE-KMS encrypted. `sts:GetCallerIdentity`, used to record the account, needs no permission.

**Live mode has been tested with botocore Stubber (real boto3 clients, stubbed AWS responses), not against a
real AWS account.**

## Benchmark

Measured on the development laptop: AMD Ryzen 5 7530U (6 cores / 12 threads), 15.4 GB RAM, NVMe SSD,
Windows 11, Python 3.12.6, DuckDB 2.0.0. Data: `trailhound simulate --target-events 1000000`, i.e. the
seeded week padded with EC2 fleet traffic, written as 1,528 gzipped S3-layout files (117 MB compressed).

| Step | Run 1 (fresh files) | Run 2 (same files) |
| --- | --- | --- |
| `ingest` 1,084,177 events into a DuckDB case file (858 MB) | 101.6 s | 71.9 s |
| `hunt`: 36 rules + logging-gap check | 13.7 s | 13.0 s |
| `investigate --access-key AKIAIOSFODNN7EXAMPLE` (recursive pivots, 296 events in scope) | 0.31 s | 0.3 s |

The attack events were still found in the haystack: 278 of the 281 attacker events are covered by a finding
(the 3 that are not are the root scenario's two failed sign-ins, below TH-005's threshold of five, plus the
Lambda service's own AssumeRole for the attacker's function).

`python scripts/benchmark.py --events 1000000` reproduces it; the generated logs are not part of the timing.

## Quality

Last local run (Windows 11, Python 3.12.6): **119 tests passed**, **98% line coverage** of the `trailhound`
package (every module 95% or more), `ruff check`, `ruff format --check` and `mypy --strict` clean. CI runs the
same on Python 3.12 and 3.13 on every push.

What the tests check, against the simulator's ground truth:

- every injected scenario is detected with its expected ATT&CK techniques;
- the pivot finds every attacker-created access key, user and role session, with the right confidence, and
  the revoke list covers all of them;
- false positives on the identical week without attacks are measured (one week, seed 42: 9 findings, of which
  1 high, all from benign look-alikes planted on purpose; three seeds: 28, see
  [docs/EVALUATION.md](docs/EVALUATION.md));
- every input format parses to the same events (S3 export, console download, `lookup-events` output, JSON
  Lines, bare arrays, gzip or not), with de-duplication;
- the Sigma translator (modifiers, wildcards, conditions, refusals);
- live mode against botocore Stubber (pagination, throttling backoff, pivot re-fetch, trail bucket, refusing
  the investigated key);
- the JSON report matches its documented schema; the STIX bundle validates with the `stix2` library.

## More

- **Real data**: `aws s3 sync s3://<bucket>/AWSLogs/<account>/CloudTrail/ logs/` then `trailhound ingest logs/`.
  Summit Route's public [flaws.cloud dataset](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/)
  (real attack traffic against a CTF account, about 240 MB, still downloadable on 2026-10-30) can be fetched with
  `python scripts/fetch_flaws.py`; it goes into the git-ignored `data/` folder and is never committed.
- **Sigma**: rules with `logsource: product: aws, service: cloudtrail` load with `--sigma`. pySigma has no
  CloudTrail backend (checked), so TrailHound translates the common subset itself. All 58 AWS CloudTrail rules in SigmaHQ (commit 05d1031, 2026-10-21) translate and run without SQL errors, and 8 of them fire on the simulated week; translating is not the same as validating each one against real attacks. See [docs/SIGMA.md](docs/SIGMA.md).
- **STIX 2.1**: `trailhound report --stix bundle.json`.

## Limitations

- **The demo data is synthetic.** Detection quality is measured against a simulator written by the same
  author as the rules. That shows the rules fire on the behaviour they target and how noisy they are on one
  simulated company; it does not prove real-world precision or recall.
- **S3 object-level activity is only visible if data events were enabled** on the trail. Without them,
  `GetObject` bursts and bucket listings are not in the logs.
- **Event history (`--live` without `--trail-bucket`) covers 90 days of management events only**: no data
  events, nothing older.
- **Rule coverage is narrow**: 36 rules focused on IAM, STS, S3, CloudTrail, EC2 credentials and Lambda;
  nothing yet for ECS/EKS, SageMaker, Bedrock abuse, SES spam, Organizations or cross-account attacks.
- Learning-based rules (new IP, new region) learn from the start of the loaded data, so short datasets are
  noisy. Instance-credential theft is detected from behaviour, not from AWS IP ranges.
- Live mode is only tested with mocks (see above).

## Roadmap

- Pivot through RunInstances instance profiles, ECS task roles and cross-account role chains.
- Rules for compute abuse (ECS, SageMaker, Bedrock), SES and Organizations changes.
- A stored baseline so learning-based rules work on short incident windows.
- Evaluate against the flaws.cloud dataset and publish what the rules find there.
- A TheHive / Shuffle example playbook consuming the JSON report.

## Lab and educational use

TrailHound is a lab and learning project. The demo data is synthetic: the company, people and keys are
fictional, every IP is in an RFC 5737 documentation range, the account is AWS's documentation account
`111122223333`, and the leaked key is AWS's documentation example `AKIAIOSFODNN7EXAMPLE`. Use TrailHound only
on logs you are authorised to analyse, and do not treat its verdict as a substitute for a professional
incident response.

## Docs

[Architecture](docs/ARCHITECTURE.md) · [Writing rules](docs/WRITING_RULES.md) · [Rule catalog](docs/RULES.md) ·
[Sigma support](docs/SIGMA.md) · [JSON output](docs/JSON_OUTPUT.md) · [IAM policy](docs/IAM_POLICY.json) ·
[Evaluation](docs/EVALUATION.md) · [keyleak handoff](docs/KEYLEAK_INTEGRATION.md) · [Decisions](docs/DECISIONS.md) ·
[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

MIT licensed. See [LICENSE](LICENSE).
