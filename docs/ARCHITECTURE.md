# Architecture

**[▶ Live demo](https://redakarrach.github.io/trailhound/)** · [sample report](https://redakarrach.github.io/trailhound/report.html) · [README](../README.md) · companion to [keyleak](https://github.com/RedaKarrach/keyleak)

TrailHound is a single Python package with no server. Each investigation is a case: a folder under `cases/<name>/`
holding one DuckDB database (events, credentials, sessions, findings, fetch log, metadata) and the reports.

```mermaid
flowchart LR
    subgraph inputs[Inputs]
        S3[S3 trail export<br/>.json.gz]
        EH[Event history<br/>console / lookup-events]
        JL[JSON Lines]
        SIM[trailhound simulate<br/>+ ground_truth.json]
        KL[keyleak JSON]
        LIVE[AWS LookupEvents<br/>--live, read-only]
    end
    subgraph db[DuckDB case file]
        RAW[(raw records)] --> EV[(events<br/>normalised)]
        EV --> CR[(credentials<br/>who issued which key)]
        EV --> SE[(sessions)]
        EV --> FI[(findings)]
    end
    LIVE --> ING
    S3 --> ING[ingest]
    EH --> ING
    JL --> ING
    SIM --> S3
    ING --> RAW
    RULES[YAML rules] --> COMP[compiler<br/>Sigma-style to SQL]
    SIGMA[Sigma rules] --> COMP
    COMP --> DET[hunt]
    EV --> DET --> FI
    KL --> INV[investigate<br/>recursive pivots]
    EV --> INV
    CR --> INV
    FI --> INV
    INV --> GR[attack graph]
    INV --> REP[report]
    FI --> REP
    GR --> REP
    REP --> HTML[HTML]
    REP --> MD[Markdown]
    REP --> JS[JSON]
    REP --> STIX[STIX 2.1]
```

## Modules

| Module | Job |
| --- | --- |
| `simulate/` | `model.py` builds records (identities, IDs, user agents, the record layout). `world.py` is the fictional company's normal week. `scenarios.py` injects the three attacks and writes their labels. `__init__.py` writes S3 layout, JSONL, JSON or event-history files. |
| `ingest.py` | Detects each file's format, loads raw records with `read_json_objects`, normalises them into `events` with one multi-path `json_extract` per record, drops duplicate `eventID`s. |
| `identity.py` | Builds `credentials` (use and issuance of every key, parent key) and `sessions` (actor + IP + user-agent family, 30-minute gap); `trace_origin` walks parent keys. |
| `detect/compiler.py` | Sigma-style `detection` blocks to SQL `WHERE` clauses. Field names map to columns or JSON paths. |
| `detect/rules.py` | Rule model, YAML loader, Sigma import, validation. |
| `detect/engine.py` | Runs rules: match, group, cluster by time gap, apply burst / new-value logic, store findings. |
| `case.py` | Case folders, metadata (`case_meta`) and the live `fetch_log`. |
| `live.py` | Live mode: own-credential guard, region enumeration, paginated LookupEvents with backoff, trail-bucket reader, re-fetch loop driven by the pivot rules. |
| `investigate.py` | Breadth-first pivoting from keys, users, principals or IPs with confidence levels; weak IP + user-agent correlation; privilege changes; revoke list; summaries. |
| `graph.py` | Cytoscape elements: IPs, keys, identities, resources; merged edges with counts, success/failure, first/last time; pivot edges. |
| `report/` | `__init__.py` assembles one dict (summary, kill chain, findings, IOCs, checklist, timeline). `render.py` writes HTML (Jinja2), Markdown, JSON and the landing page; `stix.py` writes the STIX bundle. |
| `keyleak.py` | Reads keyleak's JSON into investigation seeds. |
| `cli.py` | Typer commands. |

## The `events` table

One row per CloudTrail record. Columns are the common CloudTrail fields in snake_case (`event_time`,
`event_source`, `event_name`, `source_ip`, `ui_type`, `access_key_id`, `issuer_arn`, `ec2_role_delivery`, ...),
the JSON objects (`request_parameters`, `response_elements`, `additional_event_data`, `resources`), the raw
record (`raw`, used for any field without a column) and derived fields:

- `success`: no `errorCode`, and for console logins `responseElements.ConsoleLogin = Success`;
- `actor`: the most specific identity (user ARN, assumed-role session ARN, root ARN, AWS service);
- `principal`: the long-lived identity behind it (the role for a role session);
- `ua_family`: the user agent without aws-cli's per-command suffix;
- `is_aws_source`: the call came from an AWS service (`*.amazonaws.com`, `AWS Internal`).

## Detection flow

For each rule: `WHERE` from the compiled detection (+ optional `where`), group by `group_by` (default
`actor`), order by time, start a new cluster when the gap to the previous match exceeds the cluster gap (or
the burst window). Burst rules keep clusters with enough events (and distinct values); new-value rules keep
events whose value was first seen after the learning period for a group that existed before it. Each kept
cluster is a finding with its event IDs, actors, IPs and keys.

## Investigation flow

```mermaid
flowchart TD
    A["seed: access key, user, principal or IP"] --> B["select its events"]
    B --> C{"successful events that issue<br/>credentials or create identities?"}
    C -- "AssumeRole*, GetSessionToken,<br/>GetFederationToken (high)" --> T["temporary key ASIA..<br/>role ARN + session name"]
    C -- "CreateAccessKey (high)" --> K["new access key"]
    C -- "CreateUser, Create/UpdateLoginProfile (medium)" --> U["that user, incl. ConsoleLogin"]
    C -- "CreateFunction + role (medium)" --> R["function role session"]
    T --> B
    K --> B
    U --> B
    R --> B
    B --> P["privilege changes:<br/>policies, trust policy, groups (edges)"]
    B --> W["other identities with the same<br/>IP + user agent (low, never merged)"]
    C -- "nothing new or depth limit" --> D["revoke list, logging gaps, graph, report"]
```

Pivoted leads only include events after the pivot event, a visited set prevents loops, and a depth limit
(default 4) stops long chains; leads beyond it are listed as skipped. In live mode the same loop drives the
fetching: every new access key or user is looked up with `LookupEvents` before the next round.

## Performance

Everything after file discovery runs inside DuckDB using all cores. Measured numbers are in the README
(`scripts/benchmark.py`).
