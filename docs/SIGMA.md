# Sigma support

**[▶ Live demo](https://redakarrach.github.io/trailhound/)** · [sample report](https://redakarrach.github.io/trailhound/report.html) · [README](../README.md) · companion to [keyleak](https://github.com/RedaKarrach/keyleak)

TrailHound imports Sigma rules whose logsource is `product: aws` and `service: cloudtrail` and translates them
to DuckDB SQL over its normalised `events` table.

```bash
trailhound sigma check path/to/rules/          # which rules translate, and why the others do not
trailhound sigma convert rule.yml              # print the SQL for one rule
trailhound hunt --sigma path/to/rules/
```

## Why not pySigma

Checked on 2026-10-30: pySigma has no AWS CloudTrail or Athena backend. The closest,
`pySigma-backend-duckdb` 0.1.4, is a pre-release that targets flat tables with Sysmon field names. CloudTrail
fields are nested JSON (`userIdentity.sessionContext.sessionIssuer.arn`, `requestParameters.bucketName`),
which would need a custom processing pipeline plus a CloudTrail-aware table layout anyway. TrailHound's own
translator is small, has no dependency beyond PyYAML, and shares its compiler with the native rules, so both
behave identically.

## Supported

- Field names exactly as CloudTrail writes them, dotted for nesting: `eventName`, `userIdentity.type`,
  `requestParameters.userName`, `additionalEventData.MFAUsed`, ... (any depth, read from the raw record).
- Values: strings, numbers, booleans, `null` (→ `IS NULL`), lists (OR).
- Wildcards `*` and `?`, escaped with `\`.
- Case-insensitive matching by default, `|cased` for exact case.
- Modifiers: `contains`, `startswith`, `endswith`, `all`, `re`, `cidr` (IPv4 and a prefix match for IPv6),
  `exists`, `fieldref`, `lt`, `lte`, `gt`, `gte`, `cased`.
- Search identifiers as maps (AND), lists of maps (OR), and keyword lists (search in the whole record).
- Conditions: `and`, `or`, `not`, parentheses, `1 of x*`, `any of x*`, `all of x*`, `1 of them`, `all of them`.
- Metadata: `level` → severity, `attack.tXXXX(.YYY)` tags → techniques, `attack.<tactic>` tags → tactics,
  `references`, `falsepositives`.

## Not supported (the rule is skipped with the reason)

- Aggregations in the condition (`| count() by x > 5`) and `timeframe`. Write a native rule with an
  `aggregate` block instead.
- Sigma correlation rules and meta rules (`correlation:`, `action:`).
- Encoding modifiers: `base64`, `base64offset`, `utf16`, `utf16le`, `utf16be`, `wide`, `windash`.
- `expand` placeholders and other modifiers not listed above.
- Any logsource other than `aws` / `cloudtrail`.

Translation is checked in `tests/test_sigma.py` (modifiers, conditions, refusals) against the synthetic
dataset. `scripts/sigma_coverage.py` measures how many rules of the public SigmaHQ repository translate.
