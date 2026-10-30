# Decisions

**[▶ Live demo](https://redakarrach.github.io/trailhound/)** · [sample report](https://redakarrach.github.io/trailhound/report.html) · [README](../README.md) · companion to [keyleak](https://github.com/RedaKarrach/keyleak)

Choices made while building TrailHound, with the reason for each. Newest last.

## Environment and workflow

1. **Python 3.12 from `C:\Python312`, virtualenv outside the repo.** The build machine has Windows long paths
   disabled (`LongPathsEnabled = 0`) and the working folder already has a ~180 character path, so the
   virtualenv lives at `~/.venvs/trailhound` (`UV_PROJECT_ENVIRONMENT`). CI uses a normal `uv sync`.
2. **uv with a committed `uv.lock`.** CI runs `uv sync --locked`, so local and CI runs use the same packages.
3. **Commits go straight to `main`.** It is a new, empty repository; there is nothing to review a PR against.
   Commit messages use conventional prefixes (`feat:`, `test:` ...) in a short, lowercase, casual style and
   carry no tool attribution.

## Data

4. **Records follow the documented CloudTrail schema** (record contents and `userIdentity` pages, checked on
   2026-10-30): `eventVersion` 1.11, `eventCategory`, `managementEvent`, `tlsDetails`,
   `sessionCredentialFromConsole`, `sessionContext.ec2RoleDelivery`, `AwsConsoleSignIn` events with
   `additionalEventData.MFAUsed`, real error codes (`AccessDenied`, `Client.UnauthorizedOperation`), and real
   event names such as `CreateFunction20150331` and `UpdateFunctionCode20150331v2`.
5. **`iam:PassRole` is not an event.** CloudTrail does not log PassRole on its own; it shows up as the `role`
   parameter of the call that uses it (`CreateFunction20150331`). The scenario and rule TH-024 model it that
   way instead of inventing a `PassRole` event.
6. **Fictional but plausible network.** Every IP is in an RFC 5737 documentation range (192.0.2.0/24 AWS-side
   egress, 198.51.100.0/24 the company, 203.0.113.0/24 attackers), the account is AWS's documentation account
   `111122223333`. No real host is ever implicated.
7. **Why the end of the attack is still logged.** The leaked-key attacker stops and deletes the account trail.
   In reality the events after `StopLogging` would vanish from that trail; the scenario states that an
   organisation trail kept recording, which is the common real-world setup and the reason to have one.
8. **Benign look-alikes are planted on purpose** (onboarding a user with a key, a CSPM scanner, a month-end
   bulk download, a developer in a hotel, Terraform opening 443). Without them a false-positive measurement on
   synthetic data would be meaningless.
9. **Generation order is fixed** (baseline, then all scenarios, then fleet padding) so the baseline is
   byte-identical with or without attacks. That is what makes "baseline-only" a fair false-positive test.
10. **S3 files are grouped per region and hour**, buffered in 150k-event batches; real delivery is every
    ~5 minutes, which would only add file-open overhead to the synthetic data.
11. **flaws.cloud dataset**: still downloadable on 2026-10-30 (`summitroute.com/downloads/flaws_cloudtrail_logs.tar`,
    251,688,960 bytes, HTTP 200). `scripts/fetch_flaws.py` downloads and extracts it with tarfile's `data`
    filter; `data/` is git-ignored and nothing is committed.

## Engine

12. **Parsing happens in DuckDB, not Python.** `read_json_objects` + one multi-path `json_extract_string`
    call per record parses each record once. A Python `json.loads` loop was the obvious alternative and is
    several times slower at 1M events.
13. **`maximum_object_size` = 64 MB.** 512 MB made DuckDB reserve per-thread buffers and run out of memory on
    a 16 GB laptop; 64 MB is well above real CloudTrail file sizes.
14. **Duplicates are dropped by `eventID`**, so overlapping exports (S3 + event history) can be loaded together.
15. **Sessions = actor + source IP + user-agent family, split on a 30-minute gap.** The aws-cli embeds the
    command in the user agent (`md/command#iam.list-users`); that suffix is stripped first or every CLI call
    would be its own session.
16. **Identity resolution is a `credentials` table**: who used each key, which call issued it
    (`CreateAccessKey`, `AssumeRole*`, `GetSessionToken`, `GetFederationToken`) and with which parent key.
    Walking `parent_key` traces temporary credentials back to the long-term key.

## Detection

17. **pySigma checked first.** The only SQL-flavoured backend on PyPI is `pySigma-backend-duckdb` 0.1.4
    (pre-release, January 2026). It targets flat tables with Sysmon field names; CloudTrail fields are nested
    JSON paths (`userIdentity.sessionContext.sessionIssuer.arn`, `requestParameters.*`). No Athena/CloudTrail
    backend exists. TrailHound therefore has its own translator for the common subset (see docs/SIGMA.md).
18. **One compiler for both rule kinds.** Native rules use Sigma's `detection` syntax and CloudTrail field
    names, plus two TrailHound additions: `aggregate` (burst / new_value) and a `where` SQL clause for things
    Sigma cannot express (field-to-field comparisons, joins to the credentials table). Rule packs that use
    `where` are code; only load ones you trust. Imported Sigma rules never get a `where`.
19. **Bursts are gap-based clusters** (no pause longer than the window) rather than true sliding windows. It
    is one window-function pass in SQL and gives the same answer for the bursty behaviour these rules target.
20. **`new_value` learns from the start of the loaded data** (default 48 h). That is honest about what an
    offline tool can know, and is noisy on short datasets; documented on each rule.
21. **No AWS IP-range file is bundled.** It changes weekly and the tool must stay offline, so stolen-instance
    credentials are detected by behaviour (a session seen from a new IP, or from outside private ranges).

## Investigation and reports

22. **`CreateAccessKey` pivots to the new key, not the whole user.** The user (alice in the demo) is often a
    victim; pulling in all of her normal work would bury the attacker. `CreateUser` does pivot to the whole
    user, because the attacker owns it. Pivoted leads only include events after the pivot happened.
23. **Report libraries from cdnjs** (Cytoscape.js 3.30.2, vis-timeline 7.7.3) and the Inter font from Google
    Fonts, as the brief asked for a CDN. Data is inlined; if the CDN is unreachable the tables still work and
    the page says why the charts are missing.
24. **Report design: a "case file", not a dashboard.** After feedback on a first generic version: verdict
    stamp, numbered case index, ATT&CK kill chain as the centrepiece, blaze-orange accent. Fonts were then
    simplified to Inter only, with tabular figures, after the monospace dotted zeros were found distracting.
25. **The verdict is a labelled heuristic** ("Likely compromise" when a high/critical finding touches the
    scope); the report says so.
26. **STIX 2.1 is written by hand** with deterministic UUIDv5 IDs and validated in the tests with the
    `stix2` library. Access key IDs become `user-account` objects with `account_type: aws-access-key`.
27. **The Pages site has two pages**: a plain-language landing page (logs + key ID → TrailHound → report,
    with a step-through of the real demo investigation) and the full report. Added at the user's request.

## keyleak

28. **Read-only handoff through keyleak's documented JSON** (`investigate --json`,
    `~/.keyleak/last_investigate.json`, `sweep --json`). keyleak is not modified. Details in
    docs/KEYLEAK_INTEGRATION.md.

## Revision to the updated brief

29. **The leaked key is `AKIAIOSFODNN7EXAMPLE`** (AWS's documentation example), fixed regardless of the seed,
    so the README commands work as written. Everything else stays seeded.
30. **Privilege escalation now includes AssumeRole into `AcmeAdminRole`**, whose session rewrites the role's
    trust policy to trust an outside account (new rule TH-027, ATT&CK T1098). Recon runs DescribeInstances and
    DescribeSecurityGroups in all 17 default regions.
31. **Ground truth lists exactly what the pivot must find**: `created_access_keys`, `created_users`,
    `role_sessions` (with role ARN and session name) and `privilege_changes` (event IDs). The tests check every
    one of them for every scenario.
32. **Pivot rules follow the brief exactly**, with one documented addition: CreateFunction passing a role
    pivots to that role's session named after the function (medium confidence). Without it the Lambda-based
    privilege escalation in scenario 1 would be invisible. Confidence: seed and logged credential issuance
    (STS calls, CreateAccessKey) are high; identities the attacker created (CreateUser, Create/UpdateLoginProfile,
    the Lambda session) are medium; IP + user-agent correlation is low and listed, never merged.
33. **CreateLoginProfile now tracks the whole user** (including later ConsoleLogin events), as the brief asks,
    instead of only its console activity.
34. **Logging gaps**: CloudTrail changes are findings (TH-040/041/042), and `TH-GAP` reports a silence longer
    than both 60 minutes and 20 times the account's median time between events. The relative threshold keeps
    quiet accounts from flagging every night.
35. **Cases** live in `cases/<name>/` (`TRAILHOUND_CASES` moves the root) with `case.duckdb`, the logs written by
    `simulate` and the reports. `--db` still points at any DuckDB file. `investigate` remembers its seeds so
    `report` can be re-run without them.
36. **`detect` became `hunt`**, per the brief (the old name stays as a hidden alias). `rules test` runs every
    rule on simulated attacks and on the identical week without them, and fails if a rule errors or a
    scenario's expected technique is missed.
37. **Live mode uses boto3 as an optional extra** (`pip install 'trailhound[live]'`). It refuses to start when
    the credentials in use are one of the keys under investigation, enumerates enabled regions with
    `ec2:DescribeRegions`, pages through `LookupEvents` with exponential backoff on throttling, re-fetches every
    new key and user the pivot rules find, and caches everything in the case with a `fetch_log` table.
    **It has been tested only with botocore Stubber** (real boto3 clients, stubbed responses); no run against a
    real AWS account was made.
38. **The JSON report has a version (`schema_version: "1.0"`)** and a field reference in docs/JSON_OUTPUT.md,
    pinned by a test.
39. **Terminal output of `investigate` is a summary** (trail, top findings, first 12 revoke items, logging
    tampering, report path) so it fits one screen in the demo GIF; `--full` prints everything.
40. **Demo GIFs.** The report GIF is recorded with Playwright and converted with ffmpeg (palette, 880 px, 8 fps);
    it was first produced locally (ffmpeg 8.1, 4.2 MB) to tune size and pacing. VHS 0.12.1 and ttyd 1.7.7 were installed on the Windows build machine, but VHS could
    not run the tape there: Windows' process search resolves `bash` to the WSL stub before Git Bash, and with
    PowerShell as the shell VHS hung waiting for the prompt. The terminal GIF is therefore rendered from the
    committed `docs/demo.tape` by the manual `demo-gifs` workflow (charmbracelet/vhs-action on ubuntu-latest)
    and the resulting artifact is committed. Both committed GIFs come from that workflow's run 41118158540
    (demo.gif 0.6 MB / 19 s, report.gif 4.7 MB). asciinema + agg was not needed as a fallback.
