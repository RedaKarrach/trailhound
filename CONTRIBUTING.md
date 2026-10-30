# Contributing

Thanks for looking. Issues and pull requests are welcome, especially new detection rules, parsers for other
CloudTrail export shapes, and false-positive reports from real (sanitised) logs.

## Setup

```bash
uv sync --extra dev
uv run pytest
```

Before opening a PR:

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest --cov=trailhound
```

## Adding a rule

1. Add it to a file in `src/trailhound/rules/` (see [docs/WRITING_RULES.md](docs/WRITING_RULES.md)).
2. If the simulator has (or should have) the behaviour, assert it in `tests/test_detection.py`, and make sure
   `test_false_positives_on_baseline_are_measured` still reflects reality. Update the expected numbers there
   rather than tuning the rule to the test.
3. Regenerate the catalog: `uv run trailhound rules catalog --out docs/RULES.md`, and the evaluation:
   `uv run python scripts/evaluate.py`.

## Ground rules

- No network access in the tool itself; it must work offline.
- Never commit real CloudTrail data, keys or account IDs. Use the simulator or RFC 5737 / documentation values.
- Numbers in the docs (benchmarks, false positives) come from running the scripts, not from estimates.
