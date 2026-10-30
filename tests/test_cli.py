from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from trailhound.cli import app

from .conftest import FIXTURES

runner = CliRunner(env={"COLUMNS": "220"})


@pytest.fixture(scope="module")
def cases(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """`trailhound simulate` straight into the default case, as in the README quickstart."""
    root = tmp_path_factory.mktemp("cases")
    mp = pytest.MonkeyPatch()
    mp.setenv("TRAILHOUND_CASES", str(root))
    r = runner.invoke(app, ["simulate", "--seed", "9", "--days", "6"])
    assert r.exit_code == 0, r.output
    assert "AKIAIOSFODNN7EXAMPLE" in r.output and "loaded" in r.output
    yield root
    mp.undo()


@pytest.fixture
def in_cases(cases: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("TRAILHOUND_CASES", str(cases))
    return cases


def test_version() -> None:
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and "trailhound 0.1.0" in r.output


def test_investigate_quickstart(in_cases: Path) -> None:
    r = runner.invoke(app, ["investigate", "--access-key", "AKIAIOSFODNN7EXAMPLE"])
    assert r.exit_code == 0, r.output
    for text in (
        "Trail: identities followed",
        "backup-svc-2",
        "Revoke list",
        "Top findings",
        "Logging tampering",
        "Report:",
    ):
        assert text in r.output, text
    folder = in_cases / "default"
    for name in ("report.html", "report.md", "report.json", "case.duckdb"):
        assert (folder / name).exists()
    data = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.0" and data["investigation"]["revoke"]


def test_hunt_and_report_reuse_seeds(in_cases: Path, tmp_path: Path) -> None:
    r = runner.invoke(
        app, ["hunt", "--json", str(tmp_path / "f.json"), "--min-severity", "high", "--sigma", str(FIXTURES / "sigma")]
    )
    assert r.exit_code == 0, r.output
    assert json.loads((tmp_path / "f.json").read_text(encoding="utf-8"))
    r = runner.invoke(
        app,
        [
            "investigate",
            "--access-key",
            "AKIAIOSFODNN7EXAMPLE",
            "--no-report",
            "--json",
            str(tmp_path / "i.json"),
            "--correlation-window",
            "10m",
        ],
    )
    assert r.exit_code == 0, r.output
    assert json.loads((tmp_path / "i.json").read_text(encoding="utf-8"))["kind"] == "trailhound-investigation"
    out = {k: tmp_path / f"r.{k}" for k in ("html", "md", "json", "stix")}
    r = runner.invoke(
        app,
        [
            "report",
            "--html",
            str(out["html"]),
            "--md",
            str(out["md"]),
            "--json",
            str(out["json"]),
            "--stix",
            str(out["stix"]),
            "--note",
            "test",
        ],
    )
    assert r.exit_code == 0, r.output
    assert all(p.stat().st_size > 1000 for p in out.values())
    assert "AKIAIOSFODNN7EXAMPLE" in out["md"].read_text(encoding="utf-8")  # seeds came from the case
    r = runner.invoke(app, ["hunt", "--gap", "off"])
    assert r.exit_code == 0


def test_named_case_ingest_and_db_override(in_cases: Path, tmp_path: Path) -> None:
    logs = in_cases / "default" / "logs"
    r = runner.invoke(app, ["ingest", str(logs), "--case", "other"])
    assert r.exit_code == 0 and "skipped 1 file" in r.output and (in_cases / "other" / "case.duckdb").exists()
    r = runner.invoke(app, ["ingest", str(logs), "--db", str(tmp_path / "x" / "x.duckdb")])
    assert r.exit_code == 0 and (tmp_path / "x" / "x.duckdb").exists()
    r = runner.invoke(app, ["hunt", "--case", "bad name!"])
    assert r.exit_code == 2 and "invalid case name" in r.output


def test_report_from_keyleak(in_cases: Path, tmp_path: Path) -> None:
    doc = {
        "kind": "investigate",
        "root": {"kind": "AccessKeyId", "value": "AKIAIOSFODNN7EXAMPLE"},
        "reports": [],
        "suspect_ips": ["203.0.113.66"],
        "verdict": "suspicious",
        "lookback_days": 90,
    }
    f = tmp_path / "kl.json"
    f.write_text(json.dumps(doc), encoding="utf-8")
    r = runner.invoke(app, ["investigate", "--from-keyleak", str(f), "--no-keyleak-ips", "--no-report"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["report", "--from-keyleak", str(f), "--md", str(tmp_path / "kl.md")])
    assert r.exit_code == 0 and "keyleak verdict" in (tmp_path / "kl.md").read_text(encoding="utf-8")


def test_sessions_and_rules(in_cases: Path, tmp_path: Path) -> None:
    r = runner.invoke(app, ["sessions", "--actor", "svc-legacy", "--limit", "5"])
    assert r.exit_code == 0 and "svc-legacy-deploy" in r.output
    r = runner.invoke(app, ["rules", "list", "--sigma", str(FIXTURES / "sigma")])
    assert r.exit_code == 0 and "TH-040" in r.output
    r = runner.invoke(app, ["rules", "catalog", "--out", str(tmp_path / "RULES.md")])
    text = (tmp_path / "RULES.md").read_text(encoding="utf-8")
    assert r.exit_code == 0 and "## TH-001" in text and "attack.mitre.org" in text


def test_rules_test() -> None:
    r = runner.invoke(app, ["rules", "test", "--seed", "42"])
    assert r.exit_code == 0, r.output
    assert "every scenario's expected ATT&CK techniques were detected" in r.output


def test_rules_test_fails_when_a_rule_breaks(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yml"
    bad.write_text(
        "id: BAD-1\ntitle: t\nseverity: low\ndescription: d\nwhere: no_such_column = 1\n"
        "detection: {s: {eventName: x}, condition: s}\n",
        encoding="utf-8",
    )
    r = runner.invoke(app, ["rules", "test", "--rules", str(bad)])
    assert r.exit_code == 1 and "BAD-1 failed" in r.output


def test_sigma_commands() -> None:
    r = runner.invoke(app, ["sigma", "convert", str(FIXTURES / "sigma" / "cloudtrail_stopped.yml")])
    assert r.exit_code == 0 and "lower(event_name) = 'stoplogging'" in r.output
    r = runner.invoke(app, ["sigma", "convert", str(FIXTURES / "sigma" / "unsupported_base64.yml")])
    assert r.exit_code == 1 and "cannot translate" in r.output
    r = runner.invoke(app, ["sigma", "check", str(FIXTURES / "sigma")])
    assert r.exit_code == 0 and "4 translated, 3 skipped" in r.output


def test_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRAILHOUND_CASES", str(tmp_path / "empty"))
    for cmd in (["hunt"], ["investigate", "--access-key", "AKIAX"], ["report"], ["sessions"]):
        r = runner.invoke(app, cmd)
        assert r.exit_code == 2 and "no events loaded" in r.output, cmd
    r = runner.invoke(app, ["ingest", str(tmp_path / "missing")])
    assert r.exit_code == 2
    r = runner.invoke(app, ["simulate", str(tmp_path / "s"), "--days", "3"])
    assert r.exit_code == 2 and "days" in r.output
    r = runner.invoke(app, ["simulate", str(tmp_path / "s"), "--scenarios", "bogus", "--no-ingest"])
    assert r.exit_code == 2
    r = runner.invoke(app, ["investigate"])
    assert r.exit_code == 2 and "at least one" in r.output
    f = tmp_path / "x.json"
    f.write_text('{"kind": "nope"}', encoding="utf-8")
    r = runner.invoke(app, ["investigate", "--from-keyleak", str(f)])
    assert r.exit_code == 2 and "keyleak" in r.output


def test_live_refuses_ip_seed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRAILHOUND_CASES", str(tmp_path))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAINVESTIGATOR0001")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    r = runner.invoke(app, ["investigate", "--ip", "203.0.113.66", "--live", "--regions", "us-east-1"])
    assert r.exit_code == 2 and "access key or user name" in r.output


def test_live_refuses_the_leaked_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRAILHOUND_CASES", str(tmp_path))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    r = runner.invoke(app, ["investigate", "--access-key", "AKIAIOSFODNN7EXAMPLE", "--live"])
    assert r.exit_code == 2 and "refusing" in r.output


def test_demo(tmp_path: Path) -> None:
    r = runner.invoke(app, ["demo", str(tmp_path / "site")])
    assert r.exit_code == 0, r.output
    for name in ("index.html", "report.html", "report.md", "report.json", "stix-bundle.json", "ground_truth.json"):
        assert (tmp_path / "site" / name).exists()
