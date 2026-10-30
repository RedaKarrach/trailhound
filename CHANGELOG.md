# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-10-30

### Added

- `trailhound simulate`: seeded generator of CloudTrail records following the documented schema (eventVersion
  1.11), with a 7-day baseline for a fictional company and three labelled attacks (leaked IAM user key,
  EC2 instance credentials stolen through IMDS, root console login without MFA). Writes S3 layout, JSONL,
  JSON or event-history output plus `ground_truth.json`; can pad to millions of events.
- Ingestion into DuckDB of S3 exports (gzipped `{"Records": [...]}`), console event-history downloads,
  `aws cloudtrail lookup-events` output, JSON Lines and bare arrays, with de-duplication by `eventID`.
- Identity resolution (`credentials` table, parent-key tracing) and session reconstruction.
- 35 YAML detection rules mapped to MITRE ATT&CK, with burst and new-value aggregations.
- Sigma import for `aws/cloudtrail` rules (common subset; unsupported features are reported).
- `investigate` by access key, principal or IP with recursive pivots through created keys, users, login
  profiles, assumed roles and Lambda role sessions; attack-path graph.
- Reports: interactive HTML (kill chain, timeline, attack graph, findings, blast radius, IOCs, checklist),
  Markdown, JSON and STIX 2.1.
- keyleak handoff (`--from-keyleak`).
- `trailhound demo` and a GitHub Pages workflow publishing the demo.
- Scripts: benchmark, evaluation against ground truth, flaws.cloud fetcher, SigmaHQ coverage, screenshots,
  Mermaid validation.

[0.1.0]: https://github.com/RedaKarrach/trailhound/releases/tag/v0.1.0
