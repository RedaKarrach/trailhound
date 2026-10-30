"""TrailHound command line."""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .detect.compiler import UnsupportedFeature
from .detect.engine import Finding, load_findings, run_rules
from .detect.rules import SEVERITIES, Rule, RuleError, load_rules, load_sigma
from .ingest import connect, ingest, require_events
from .investigate import DEFAULT_MAX_DEPTH, Investigation, Investigator, Lead, leads_from_args

app = typer.Typer(
    help="TrailHound: offline AWS CloudTrail forensic investigator. From a leaked key to a full blast-radius report.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode=None,
)
rules_app = typer.Typer(help="List and document detection rules.", no_args_is_help=True)
sigma_app = typer.Typer(help="Translate Sigma rules (logsource aws/cloudtrail).", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(sigma_app, name="sigma")
console = Console(stderr=True)
out = Console()

DbOpt = Annotated[Path, typer.Option("--db", help="DuckDB database file holding the case.")]
SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green", "info": "dim"}


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return t.replace(tzinfo=None) if t.tzinfo else t


def _fail(msg: str, code: int = 2) -> typer.Exit:
    console.print(f"[bold red]error:[/] {msg}")
    return typer.Exit(code)


def _version(value: bool) -> None:
    if value:
        out.print(f"trailhound {__version__}")
        raise typer.Exit()


@app.callback()
def main_cb(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show the version and exit.")
    ] = False,
) -> None:
    """Offline CloudTrail forensics."""


@app.command()
def simulate(
    out_dir: Annotated[Path, typer.Argument(help="Directory to write logs and ground_truth.json into.")],
    seed: Annotated[int, typer.Option(help="Random seed; same seed, same logs.")] = 42,
    days: Annotated[int, typer.Option(help="Days of baseline activity (scenarios need >= 6).")] = 7,
    start: Annotated[str, typer.Option(help="First day (UTC, ISO date).")] = "2026-10-05",
    scenarios: Annotated[str, typer.Option(help="Comma list of leaked-key,imds,root, or 'all' / 'none'.")] = "all",
    fmt: Annotated[str, typer.Option("--format", help="s3 | jsonl | json | event-history")] = "s3",
    target_events: Annotated[int | None, typer.Option(help="Pad with extra EC2 fleet traffic up to N events.")] = None,
) -> None:
    """Generate realistic CloudTrail logs with labelled attack scenarios."""
    from .simulate import SCENARIOS
    from .simulate import simulate as run_sim

    chosen = (
        list(SCENARIOS)
        if scenarios == "all"
        else []
        if scenarios == "none"
        else [s.strip() for s in scenarios.split(",") if s.strip()]
    )
    if chosen and days < 6:
        raise _fail("attack scenarios are placed on days 3-5; use --days 6 or more, or --scenarios none")
    t0 = _dt(start + "T00:00:00+00:00")
    assert t0 is not None
    from datetime import UTC

    try:
        res = run_sim(
            out_dir,
            seed=seed,
            start=t0.replace(tzinfo=UTC),
            days=days,
            scenarios=chosen,
            fmt=fmt,
            target_events=target_events,
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    out.print(f"wrote {res.events:,} events in {res.files:,} file(s) to {out_dir} ({fmt})")
    for lab in res.labels:
        out.print(
            f"  scenario {lab.id}: {len(lab.event_ids)} events, {lab.start} -> {lab.end}, "
            f"keys {', '.join(lab.access_keys) or '-'}"
        )
    out.print(f"ground truth: {res.ground_truth}")


@app.command("ingest")
def ingest_cmd(
    paths: Annotated[list[Path], typer.Argument(help="Files or directories (S3 export, event history, JSONL).")],
    db: DbOpt = Path("trailhound.duckdb"),
    append: Annotated[bool, typer.Option(help="Add to events already in the database.")] = False,
) -> None:
    """Load CloudTrail logs into a DuckDB case file."""
    con = connect(db)
    try:
        stats = ingest(con, paths, append=append)
    except FileNotFoundError as exc:
        raise _fail(f"no such file or directory: {exc}") from exc
    out.print(
        f"{stats.events:,} events ({stats.duplicates:,} duplicates dropped) from {stats.files:,} files "
        f"in {stats.seconds:.1f}s -> {db}"
    )
    for fmt, n in stats.by_format.items():
        out.print(f"  {fmt}: {n} file(s)")
    if stats.skipped:
        out.print(
            f"  skipped {len(stats.skipped)} file(s) that are not CloudTrail: "
            + ", ".join(Path(s).name for s in stats.skipped[:5])
        )


def _load_all_rules(rules: list[Path] | None, sigma: list[Path] | None, builtin: bool = True) -> list[Rule]:
    try:
        loaded = load_rules(rules or [], builtin=builtin)
    except RuleError as exc:
        raise _fail(str(exc)) from exc
    if sigma:
        rep = load_sigma(sigma)
        loaded += rep.loaded
        console.print(f"sigma: {len(rep.loaded)} rule(s) translated, {len(rep.skipped)} skipped")
        for path, why in rep.skipped[:20]:
            console.print(f"  [dim]skipped {Path(path).name}: {why}[/]")
    return loaded


def _findings_table(findings: list[Finding], limit: int = 60) -> Table:
    t = Table(title=f"Findings ({len(findings)})", expand=False)
    for col in ("Severity", "Rule", "Finding", "ATT&CK", "Identity / group", "Events", "First seen (UTC)"):
        t.add_column(col, overflow="fold")
    for f in findings[:limit]:
        t.add_row(
            f"[{SEV_STYLE[f.severity]}]{f.severity}[/]",
            f.rule_id,
            f.title,
            ", ".join(f.techniques),
            f.group,
            str(f.event_count),
            f.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
        )
    return t


@app.command()
def detect(
    db: DbOpt = Path("trailhound.duckdb"),
    rules: Annotated[list[Path] | None, typer.Option("--rules", help="Extra native rule files/dirs.")] = None,
    sigma: Annotated[list[Path] | None, typer.Option("--sigma", help="Sigma rule files/dirs to import.")] = None,
    no_builtin: Annotated[bool, typer.Option("--no-builtin", help="Skip the built-in rules.")] = False,
    min_severity: Annotated[str, typer.Option(help="Hide findings below this severity.")] = "info",
    json_out: Annotated[Path | None, typer.Option("--json", help="Write findings as JSON.")] = None,
) -> None:
    """Run detection rules and store findings in the case file."""
    con = connect(db)
    try:
        require_events(con)
    except RuntimeError as exc:
        raise _fail(str(exc)) from exc
    loaded = _load_all_rules(rules, sigma, builtin=not no_builtin)
    run = run_rules(con, loaded)
    for rid, err in run.errors.items():
        console.print(f"[red]rule {rid} failed:[/] {err}")
    floor = SEVERITIES.index(min_severity)
    shown = [f for f in run.findings if SEVERITIES.index(f.severity) >= floor]
    out.print(_findings_table(shown))
    out.print(f"{run.rules_run} rules, {len(run.findings)} findings in {run.seconds:.2f}s")
    if json_out:
        json_out.write_text(json.dumps([f.to_dict() for f in run.findings], indent=2), encoding="utf-8")
        out.print(f"findings written to {json_out}")


def _seeds(
    access_key: list[str] | None,
    principal: list[str] | None,
    ip: list[str] | None,
    from_keyleak: Path | None,
    keyleak_ips: bool,
) -> tuple[list[Lead], list[str]]:
    leads = leads_from_args(access_key or [], principal or [], ip or [])
    notes: list[str] = []
    if from_keyleak:
        from .keyleak import KeyleakFormatError, load

        try:
            h = load(from_keyleak, include_ips=keyleak_ips)
        except KeyleakFormatError as exc:
            raise _fail(str(exc)) from exc
        leads += [lead for lead in h.leads if lead not in leads]
        notes += h.notes
    if not leads:
        raise _fail("give at least one of --access-key, --principal, --ip or --from-keyleak")
    return leads, notes


def _ensure_findings(con: object, rules: list[Rule]) -> list[Finding]:
    import duckdb

    assert isinstance(con, duckdb.DuckDBPyConnection)
    row = con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'findings'").fetchone()
    if row and row[0]:
        return load_findings(con)
    return run_rules(con, rules).findings


def _print_investigation(inv: Investigation) -> None:
    d = inv.to_dict(max_events=0)
    s = d["summary"]
    out.print(
        f"[bold]Blast radius[/] for {', '.join(d['seeds'])}: {s['events']} events "
        f"({s['success']} ok, {s['failed']} denied), {s['first_seen']} -> {s['last_seen']}"
    )
    t = Table(title="Identities followed")
    for col in ("Depth", "Lead", "How we got here", "Events", "Denied"):
        t.add_column(col, overflow="fold")
    for lr in d["leads"]:
        t.add_row(str(lr["depth"]), lr["lead"], lr["via"], str(lr["event_count"]), str(lr["failed_count"]))
    out.print(t)
    t = Table(title="Actions")
    for col in ("Action", "Total", "OK", "Denied", "First (UTC)"):
        t.add_column(col)
    for a in d["actions"]:
        t.add_row(
            f"{a['event_source'].split('.')[0]}:{a['event_name']}",
            str(a["count"]),
            str(a["success"]),
            f"[red]{a['denied']}[/]" if a["denied"] else "0",
            a["first"],
        )
    out.print(t)
    t = Table(title="Created or changed by these identities (clean these up)")
    for col in ("Type", "Name", "Event", "When", "By"):
        t.add_column(col, overflow="fold")
    for c in d["created"]:
        t.add_row(c["type"], str(c.get("name")), c["event"], c["time"], c["by"])
    out.print(t)
    out.print("Source IPs: " + ", ".join(f"{r['value']} ({r['count']})" for r in d["source_ips"]))
    out.print("Techniques: " + (", ".join(s["techniques"]) or "-"))
    if d["skipped_leads"]:
        out.print("[yellow]Not followed (depth limit):[/] " + ", ".join(x["lead"] for x in d["skipped_leads"]))


@app.command()
def investigate(
    db: DbOpt = Path("trailhound.duckdb"),
    access_key: Annotated[list[str] | None, typer.Option("--access-key", help="Access key ID to start from.")] = None,
    principal: Annotated[list[str] | None, typer.Option("--principal", help="IAM user name, ARN, or 'root'.")] = None,
    ip: Annotated[list[str] | None, typer.Option("--ip", help="Source IP address to start from.")] = None,
    from_keyleak: Annotated[Path | None, typer.Option(help="keyleak investigate/sweep JSON to seed from.")] = None,
    keyleak_ips: Annotated[bool, typer.Option(help="Also seed keyleak's suspect IPs.")] = True,
    depth: Annotated[int, typer.Option(help="How many pivots deep to follow.")] = DEFAULT_MAX_DEPTH,
    since: Annotated[str | None, typer.Option(help="Ignore events before this time (ISO).")] = None,
    until: Annotated[str | None, typer.Option(help="Ignore events after this time (ISO).")] = None,
    json_out: Annotated[Path | None, typer.Option("--json", help="Write the investigation as JSON.")] = None,
) -> None:
    """Blast radius of a key, principal or IP, following everything it created."""
    con = connect(db)
    try:
        require_events(con)
    except RuntimeError as exc:
        raise _fail(str(exc)) from exc
    leads, notes = _seeds(access_key, principal, ip, from_keyleak, keyleak_ips)
    for n in notes:
        console.print(f"[dim]{n}[/]")
    findings = _ensure_findings(con, load_rules())
    inv = Investigator(con, max_depth=depth, since=_dt(since), until=_dt(until), findings=findings).run(leads)
    _print_investigation(inv)
    if json_out:
        json_out.write_text(json.dumps(inv.to_dict(), indent=2, default=str), encoding="utf-8")
        out.print(f"investigation written to {json_out}")


@app.command()
def report(
    db: DbOpt = Path("trailhound.duckdb"),
    access_key: Annotated[list[str] | None, typer.Option("--access-key")] = None,
    principal: Annotated[list[str] | None, typer.Option("--principal")] = None,
    ip: Annotated[list[str] | None, typer.Option("--ip")] = None,
    from_keyleak: Annotated[Path | None, typer.Option(help="keyleak investigate/sweep JSON to seed from.")] = None,
    keyleak_ips: Annotated[bool, typer.Option(help="Also seed keyleak's suspect IPs.")] = True,
    depth: Annotated[int, typer.Option()] = DEFAULT_MAX_DEPTH,
    html: Annotated[Path | None, typer.Option(help="Write the interactive HTML report here.")] = None,
    md: Annotated[Path | None, typer.Option(help="Write a Markdown report here.")] = None,
    json_out: Annotated[Path | None, typer.Option("--json", help="Write the full report data as JSON.")] = None,
    stix: Annotated[Path | None, typer.Option(help="Write a STIX 2.1 bundle here.")] = None,
    title: Annotated[str, typer.Option()] = "TrailHound investigation report",
    note: Annotated[str | None, typer.Option(help="A line shown at the top of the report.")] = None,
) -> None:
    """Write HTML / Markdown / JSON / STIX reports (with an investigation if seeds are given)."""
    from .report import build
    from .report import render as rr
    from .report import stix as st

    if not any([html, md, json_out, stix]):
        html = Path("trailhound-report.html")
    con = connect(db)
    try:
        require_events(con)
    except RuntimeError as exc:
        raise _fail(str(exc)) from exc
    rules = load_rules()
    findings = _ensure_findings(con, rules)
    inv = None
    if access_key or principal or ip or from_keyleak:
        leads, notes = _seeds(access_key, principal, ip, from_keyleak, keyleak_ips)
        note = " ".join([note or "", *notes]).strip() or None
        inv = Investigator(con, max_depth=depth, findings=findings).run(leads)
    data = build(con, findings, rules, inv, title=title, note=note)
    for path, text in ((html, rr.html), (md, rr.markdown), (json_out, rr.to_json), (stix, st.dumps)):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text(data), encoding="utf-8")
            out.print(f"wrote {path}")


@app.command()
def sessions(
    db: DbOpt = Path("trailhound.duckdb"),
    actor: Annotated[str | None, typer.Option(help="Only sessions whose actor contains this text.")] = None,
    limit: Annotated[int, typer.Option()] = 30,
) -> None:
    """Reconstructed sessions (actor + IP + user agent, split on 30-minute gaps)."""
    con = connect(db)
    try:
        require_events(con)
    except RuntimeError as exc:
        raise _fail(str(exc)) from exc
    where, params = ("WHERE actor ILIKE ?", [f"%{actor}%"]) if actor else ("", [])
    rows = con.execute(
        f"""SELECT session_id, principal_name, source_ip, started, ended, n_events, n_failed,
                                  n_distinct_actions FROM sessions {where}
                           ORDER BY n_failed DESC, n_events DESC LIMIT {int(limit)}""",
        params,
    ).fetchall()
    t = Table(title="Sessions")
    for col in ("Session", "Principal", "Source IP", "Start", "End", "Events", "Denied", "Distinct actions"):
        t.add_column(col, overflow="fold")
    for r in rows:
        t.add_row(
            r[0],
            str(r[1]),
            str(r[2]),
            f"{r[3]:%Y-%m-%d %H:%M}",
            f"{r[4]:%Y-%m-%d %H:%M}",
            str(r[5]),
            str(r[6]),
            str(r[7]),
        )
    out.print(t)


@rules_app.command("list")
def rules_list(
    rules: Annotated[list[Path] | None, typer.Option("--rules")] = None,
    sigma: Annotated[list[Path] | None, typer.Option("--sigma")] = None,
) -> None:
    """List the rules that would run."""
    loaded = _load_all_rules(rules, sigma)
    t = Table(title=f"{len(loaded)} rules")
    for col in ("ID", "Severity", "Title", "ATT&CK", "Type"):
        t.add_column(col, overflow="fold")
    for r in loaded:
        kind = r.aggregate.type if r.aggregate else "match"
        t.add_row(r.id, f"[{SEV_STYLE[r.severity]}]{r.severity}[/]", r.title, ", ".join(r.attack), kind)
    out.print(t)


@rules_app.command("catalog")
def rules_catalog(
    output: Annotated[Path, typer.Option("--out", help="Markdown file to write.")] = Path("docs/RULES.md"),
) -> None:
    """Write the rule catalog (Markdown) from the YAML rules."""
    from .docs import rule_catalog

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rule_catalog(load_rules()), encoding="utf-8")
    out.print(f"wrote {output}")


@sigma_app.command("convert")
def sigma_convert(rule: Annotated[Path, typer.Argument(help="A Sigma rule file.")]) -> None:
    """Print the DuckDB SQL a Sigma rule translates to."""
    import yaml

    from .detect.engine import rule_sql
    from .detect.rules import sigma_from_dict

    try:
        doc = yaml.safe_load(rule.read_text(encoding="utf-8"))
        r = sigma_from_dict(doc, str(rule))
    except (UnsupportedFeature, yaml.YAMLError) as exc:
        raise _fail(f"cannot translate {rule.name}: {exc}", code=1) from exc
    out.print(f"-- {r.id}: {r.title} [{r.severity}] {', '.join(r.attack)}", highlight=False)
    out.print(rule_sql(r), highlight=False, markup=False)


@sigma_app.command("check")
def sigma_check(paths: Annotated[list[Path], typer.Argument(help="Sigma rule files or directories.")]) -> None:
    """Report which Sigma rules translate and why the others do not."""
    rep = load_sigma(paths)
    out.print(f"{len(rep.loaded)} translated, {len(rep.skipped)} skipped")
    reasons: dict[str, int] = {}
    for _, why in rep.skipped:
        key = why.split(":")[0][:90]
        reasons[key] = reasons.get(key, 0) + 1
    for why, n in sorted(reasons.items(), key=lambda x: -x[1]):
        out.print(f"  {n:4d}  {why}")


@app.command()
def demo(
    out_dir: Annotated[Path, typer.Argument(help="Where to write the demo site.")] = Path("site"),
    seed: Annotated[int, typer.Option()] = 42,
) -> None:
    """Simulate, ingest, detect, investigate the leaked key and write every report format."""
    import tempfile

    from .report import build
    from .report import render as rr
    from .report import stix as st
    from .simulate import simulate as run_sim

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="trailhound-demo-") as tmp:
        sim = run_sim(Path(tmp) / "logs", seed=seed)
        con = connect()
        stats = ingest(con, [Path(tmp) / "logs"])
        rules = load_rules()
        run = run_rules(con, rules)
        leaked = next(lab for lab in sim.labels if lab.id == "leaked-iam-user-key").access_keys[0]
        inv = Investigator(con, findings=run.findings).run([Lead("access_key", leaked)])
        note = (
            f"Synthetic data: {stats.events:,} CloudTrail events generated by trailhound simulate --seed "
            f"{seed} for a fictional company, with three injected attacks. The investigation starts from the "
            f"leaked access key {leaked}."
        )
        data = build(con, run.findings, rules, inv, title="TrailHound demo: leaked IAM user key", note=note)
        (out_dir / "index.html").write_text(rr.landing(data), encoding="utf-8")
        (out_dir / "report.html").write_text(rr.html(data), encoding="utf-8")
        (out_dir / "report.md").write_text(rr.markdown(data), encoding="utf-8")
        (out_dir / "report.json").write_text(rr.to_json(data), encoding="utf-8")
        (out_dir / "stix-bundle.json").write_text(st.dumps(data), encoding="utf-8")
        assert sim.ground_truth is not None
        (out_dir / "ground_truth.json").write_text(sim.ground_truth.read_text(encoding="utf-8"), encoding="utf-8")
    out.print(f"demo written to {out_dir}: index.html (overview) and report.html (the report)")
    out.print(f"  {stats.events:,} events, {len(run.findings)} findings")


def main() -> None:
    try:
        app()
    except KeyboardInterrupt:  # pragma: no cover
        sys.exit(130)


if __name__ == "__main__":  # pragma: no cover
    main()
