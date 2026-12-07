# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.2.1] - 2026-12-07

### Changed

- New logo, README banner and social preview, and a new Marketplace icon (compass, green). No change to what the tool does.

## [0.2.0] - 2026-12-07

### Added

- GitHub Action (`action.yml`, composite): ingests CloudTrail files already in the workspace, runs `hunt`, then
  `investigate` from an access key, principal, IP or keyleak file if one is given (hunt only otherwise), and
  writes the HTML, Markdown, JSON and STIX reports plus `findings.json` to `cases/<case>/`. Writes the start of
  the Markdown report to the job summary, uploads the case folder (without the DuckDB file) as an artifact,
  can fail the step on findings at or above a severity, and exposes the report paths and finding counts as
  outputs. Offline only: it takes no AWS credentials and never uses `--live`.
- CI job that runs the action on simulated logs in both modes and checks the reports and outputs.

## [0.1.0] - 2026-10-30

### Added

- `trailhound simulate`: seeded generator of CloudTrail records following the documented schema (eventVersion
  1.11), with a 7-day baseline for a fictional company and three labelled attacks (leaked IAM user key,
  EC2 instance credentials stolen through IMDS, root console login without MFA). Writes S3 layout, JSONL,
  JSON or event-history output plus `ground_truth.json`; can pad to millions of events.
- Ingestion into DuckDB of S3 exports (gzipped `{"Records": [...]}`), console event-history downloads,
  `aws cloudtrail lookup-events` output, JSON Lines and bare arrays, with de-duplication by `eventID`.
- Identity resolution (`credentials` table, parent-key tracing) and session reconstruction.
- 36 YAML detection rules mapped to MITRE ATT&CK, with burst and new-value aggregations, plus
  logging-gap detection (CloudTrail tampering and unexplained silences).
- Cases under `cases/<name>/`; `hunt`, `investigate`, `report`, `rules list`, `rules test` commands.
- Sigma import for `aws/cloudtrail` rules (common subset; unsupported features are reported).
- `investigate` by access key, principal or IP with recursive pivot rules (temporary credentials, created
  keys and users, login profiles, Lambda role sessions), confidence levels on every edge, weak IP + user-agent
  correlation that is never merged, privilege-change edges, and a revoke list with AWS CLI commands.
- Live mode (`--live`): read-only LookupEvents fetch across enabled regions with pivot re-fetching, optional
  trail-bucket reading, own-credential guard and a per-case cache. Tested with botocore Stubber only.
- Versioned JSON report (`schema_version` 1.0) documented in docs/JSON_OUTPUT.md.
- Reports: interactive HTML (kill chain, timeline, attack graph, findings, blast radius, IOCs, checklist),
  Markdown, JSON and STIX 2.1.
- keyleak handoff (`--from-keyleak`).
- `trailhound demo` and a GitHub Pages workflow publishing the demo.
- Scripts: benchmark, evaluation against ground truth, flaws.cloud fetcher, SigmaHQ coverage, screenshots,
  report GIF, Mermaid validation; `make demo` and a manual workflow that regenerate the demo GIFs.

[0.2.1]: https://github.com/RedaKarrach/trailhound/releases/tag/v0.2.1
[0.2.0]: https://github.com/RedaKarrach/trailhound/releases/tag/v0.2.0
[0.1.0]: https://github.com/RedaKarrach/trailhound/releases/tag/v0.1.0
