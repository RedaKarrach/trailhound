from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from trailhound.cli import app

from .conftest import FIXTURES

runner = CliRunner()


@pytest.fixture(scope="module")
def db(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, dict]:
    tmp = tmp_path_factory.mktemp("cli")
    logs, dbf = tmp / "logs", tmp / "case.duckdb"
    r = runner.invoke(app, ["simulate", str(logs), "--seed", "9", "--days", "6", "--format", "jsonl"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["ingest", str(logs), "--db", str(dbf)])
    assert r.exit_code == 0, r.output
    truth = json.loads((logs / "ground_truth.json").read_text(encoding="utf-8"))
    return tmp, dbf, truth


def test_version() -> None:
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and "trailhound 0.1.0" in r.output


def test_ingest_reports_skipped(db: tuple[Path, Path, dict]) -> None:
    tmp, _, _ = db
    r = runner.invoke(app, ["ingest", str(tmp / "logs"), "--db", str(tmp / "other.duckdb")])
    assert "skipped 1 file" in r.output and "ground_truth.json" in r.output


def test_detect_investigate_report(db: tuple[Path, Path, dict]) -> None:
    tmp, dbf, truth = db
    r = runner.invoke(
        app,
        [
            "detect",
            "--db",
            str(dbf),
            "--json",
            str(tmp / "f.json"),
            "--min-severity",
            "high",
            "--sigma",
            str(FIXTURES / "sigma"),
        ],
    )
    assert r.exit_code == 0, r.output
    assert json.loads((tmp / "f.json").read_text(encoding="utf-8"))
    key = next(s for s in truth["scenarios"] if s["id"] == "leaked-iam-user-key")["access_keys"][0]
    r = runner.invoke(app, ["investigate", "--db", str(dbf), "--access-key", key, "--json", str(tmp / "i.json")])
    assert r.exit_code == 0, r.output
    assert "backup-svc-2" in r.output
    inv = json.loads((tmp / "i.json").read_text(encoding="utf-8"))
    assert inv["kind"] == "trailhound-investigation"
    out = {k: tmp / f"r.{k}" for k in ("html", "md", "json", "stix")}
    r = runner.invoke(
        app,
        [
            "report",
            "--db",
            str(dbf),
            "--access-key",
            key,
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


def test_report_from_keyleak(db: tuple[Path, Path, dict]) -> None:
    tmp, dbf, truth = db
    key = next(s for s in truth["scenarios"] if s["id"] == "leaked-iam-user-key")["access_keys"][0]
    doc = {
        "kind": "investigate",
        "root": {"kind": "AccessKeyId", "value": key},
        "reports": [],
        "suspect_ips": ["203.0.113.66"],
        "verdict": "suspicious",
        "lookback_days": 90,
    }
    f = tmp / "kl.json"
    f.write_text(json.dumps(doc), encoding="utf-8")
    r = runner.invoke(app, ["investigate", "--db", str(dbf), "--from-keyleak", str(f), "--no-keyleak-ips"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["report", "--db", str(dbf), "--from-keyleak", str(f), "--md", str(tmp / "kl.md")])
    assert r.exit_code == 0 and "keyleak verdict" in (tmp / "kl.md").read_text(encoding="utf-8")


def test_sessions_and_rules(db: tuple[Path, Path, dict], tmp_path: Path) -> None:
    _, dbf, _ = db
    r = runner.invoke(app, ["sessions", "--db", str(dbf), "--actor", "svc-legacy", "--limit", "5"])
    assert r.exit_code == 0 and "svc-leg" in r.output
    r = runner.invoke(app, ["rules", "list", "--sigma", str(FIXTURES / "sigma")])
    assert r.exit_code == 0 and "TH-040" in r.output
    r = runner.invoke(app, ["rules", "catalog", "--out", str(tmp_path / "RULES.md")])
    text = (tmp_path / "RULES.md").read_text(encoding="utf-8")
    assert r.exit_code == 0 and "## TH-001" in text and "attack.mitre.org" in text


def test_sigma_commands() -> None:
    r = runner.invoke(app, ["sigma", "convert", str(FIXTURES / "sigma" / "cloudtrail_stopped.yml")])
    assert r.exit_code == 0 and "lower(event_name) = 'stoplogging'" in r.output
    r = runner.invoke(app, ["sigma", "convert", str(FIXTURES / "sigma" / "unsupported_base64.yml")])
    assert r.exit_code == 1 and "cannot translate" in r.output
    r = runner.invoke(app, ["sigma", "check", str(FIXTURES / "sigma")])
    assert r.exit_code == 0 and "4 translated, 3 skipped" in r.output


def test_errors(tmp_path: Path) -> None:
    empty = tmp_path / "empty.duckdb"
    for cmd in (["detect"], ["investigate", "--access-key", "AKIAX"], ["report"], ["sessions"]):
        r = runner.invoke(app, [*cmd, "--db", str(empty)])
        assert r.exit_code == 2 and "no events loaded" in r.output
    r = runner.invoke(app, ["ingest", str(tmp_path / "missing"), "--db", str(empty)])
    assert r.exit_code == 2
    r = runner.invoke(app, ["simulate", str(tmp_path / "s"), "--days", "3"])
    assert r.exit_code == 2 and "days" in r.output
    r = runner.invoke(app, ["simulate", str(tmp_path / "s"), "--scenarios", "bogus"])
    assert r.exit_code == 2


def test_investigate_needs_a_seed(db: tuple[Path, Path, dict]) -> None:
    _, dbf, _ = db
    r = runner.invoke(app, ["investigate", "--db", str(dbf)])
    assert r.exit_code == 2 and "at least one" in r.output


def test_bad_keyleak_file(db: tuple[Path, Path, dict], tmp_path: Path) -> None:
    _, dbf, _ = db
    f = tmp_path / "x.json"
    f.write_text('{"kind": "nope"}', encoding="utf-8")
    r = runner.invoke(app, ["investigate", "--db", str(dbf), "--from-keyleak", str(f)])
    assert r.exit_code == 2 and "keyleak" in r.output


def test_demo(tmp_path: Path) -> None:
    r = runner.invoke(app, ["demo", str(tmp_path / "site")])
    assert r.exit_code == 0, r.output
    for name in ("index.html", "report.html", "report.md", "report.json", "stix-bundle.json", "ground_truth.json"):
        assert (tmp_path / "site" / name).exists()
