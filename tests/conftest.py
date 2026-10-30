from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb
import pytest

from trailhound.detect.engine import Finding, run_rules
from trailhound.detect.rules import Rule, load_rules
from trailhound.ingest import connect, ingest
from trailhound.simulate import simulate

FIXTURES = Path(__file__).parent / "fixtures"


@dataclass
class Case:
    root: Path
    con: duckdb.DuckDBPyConnection
    rules: list[Rule]
    findings: list[Finding]
    truth: dict[str, Any]

    def scenario(self, sid: str) -> dict[str, Any]:
        return next(s for s in self.truth["scenarios"] if s["id"] == sid)

    @property
    def attack_event_ids(self) -> set[str]:
        return {e for s in self.truth["scenarios"] for e in s["event_ids"]}


def _case(tmp: Path, scenarios: tuple[str, ...]) -> Case:
    logs = tmp / "logs"
    simulate(logs, seed=42, scenarios=scenarios)
    con = connect()
    ingest(con, [logs])
    rules = load_rules()
    run = run_rules(con, rules)
    assert not run.errors, run.errors
    findings = run.findings
    truth = json.loads((logs / "ground_truth.json").read_text(encoding="utf-8"))
    return Case(logs, con, rules, findings, truth)


@pytest.fixture(scope="session")
def case(tmp_path_factory: pytest.TempPathFactory) -> Case:
    """The full synthetic week with all three attacks."""
    return _case(tmp_path_factory.mktemp("full"), ("leaked-key", "imds", "root"))


@pytest.fixture(scope="session")
def baseline(tmp_path_factory: pytest.TempPathFactory) -> Case:
    """The same week with no attacks: everything that fires here is a false positive."""
    return _case(tmp_path_factory.mktemp("baseline"), ())


@pytest.fixture
def con() -> duckdb.DuckDBPyConnection:
    return connect()
