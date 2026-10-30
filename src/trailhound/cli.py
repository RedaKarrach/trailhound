"""TrailHound command line."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import duckdb
import typer
from rich import box
from rich.console import Console
from rich.table import Table

from . import __version__
from .case import DEFAULT_CASE, get_meta, open_case, set_meta
from .detect.compiler import UnsupportedFeature
from .detect.engine import Finding, load_findings, run_rules
from .detect.rules import SEVERITIES, Rule, RuleError, load_rules, load_sigma, parse_duration
from .ingest import ingest, require_events
from .investigate import (
    DEFAULT_CORRELATION_WINDOW,
    DEFAULT_MAX_DEPTH,
    Investigation,
    Investigator,
    Lead,
    leads_from_args,
)

app = typer.Typer(
    help="TrailHound: investigate AWS CloudTrail logs to show what an attacker did with a leaked access key.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode=None,
)
rules_app = typer.Typer(help="List, test and document detection rules.", no_args_is_help=True)
sigma_app = typer.Typer(help="Translate Sigma rules (logsource aws/cloudtrail).", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(sigma_app, name="sigma")
console = Console(stderr=True)
out = Console()

CaseOpt = Annotated[str, typer.Option("--case", "-c", help="Case name; stored under cases/<name>/.")]
DbOpt = Annotated[Path | None, typer.Option("--db", help="Use this DuckDB file instead of the case's own.")]
SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green", "info": "dim"}
CONF_STYLE = {"high": "bold", "medium": "yellow", "low": "dim"}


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


def _open(case: str, db: Path | None, *, need_events: bool = True) -> tuple[Path, duckdb.DuckDBPyConnection]:
    try:
        folder, con = open_case(case, db)
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    if need_events:
        try:
            require_events(con)
        except RuntimeError as exc:
            raise _fail(f"{exc} (case {case!r})") from exc
    return folder, con


@app.callback()
def main_cb(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show the version and exit.")
    ] = False,
) -> None:
    """Offline CloudTrail forensics."""


@app.command()
def simulate(
    out_dir: Annotated[Path | None, typer.Argument(help="Where to write logs (default: cases/<case>/logs).")] = None,
    case: CaseOpt = DEFAULT_CASE,
    seed: Annotated[int, typer.Option(help="Random seed; same seed, same logs.")] = 42,
    days: Annotated[int, typer.Option(help="Days of baseline activity (scenarios need >= 6).")] = 7,
    start: Annotated[str, typer.Option(help="First day (UTC, ISO date).")] = "2026-10-05",
    scenarios: Annotated[str, typer.Option(help="Comma list of leaked-key,imds,root, or 'all' / 'none'.")] = "all",
    fmt: Annotated[str, typer.Option("--format", help="s3 | jsonl | json | event-history")] = "s3",
    target_events: Annotated[int | None, typer.Option(help="Pad with extra EC2 fleet traffic up to N events.")] = None,
    load: Annotated[bool, typer.Option("--ingest/--no-ingest", help="Load the logs into the case.")] = True,
) -> None:
    """Generate realistic CloudTrail logs with labelled attack scenarios (and load them into a case)."""
    from .simulate import SCENARIOS
    from .simulate import simulate as run_sim

    if scenarios == "all":
        chosen = list(SCENARIOS)
    elif scenarios == "none":
        chosen = []
    else:
        chosen = [s.strip() for s in scenarios.split(",") if s.strip()]
    if chosen and days < 6:
        raise _fail("attack scenarios are placed on days 3-5; use --days 6 or more, or --scenarios none")
    t0 = datetime.fromisoformat(start).replace(tzinfo=UTC)
    if out_dir is None:
        folder, con = _open(case, None, need_events=False)
        con.close()
        out_dir = folder / "logs"
    try:
        res = run_sim(out_dir, seed=seed, start=t0, days=days, scenarios=chosen, fmt=fmt, target_events=target_events)
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    out.print(f"wrote {res.events:,} CloudTrail events in {res.files:,} file(s) to {out_dir} ({fmt})")
    for lab in res.labels:
        keys = ", ".join(lab.access_keys[:1]) or "-"
        out.print(f"  hidden attack: {lab.name} ({len(lab.event_ids)} events, {lab.start[:16]} UTC, key {keys})")
    out.print(f"  ground truth: {res.ground_truth}")
    if load:
        folder, con = _open(case, None, need_events=False)
        stats = ingest(con, [out_dir])
        set_meta(con, "sources", [str(out_dir)])
        out.print(f"loaded {stats.events:,} events into case {case!r} ({folder / 'case.duckdb'})")
        if res.labels:
            out.print("next: [bold]trailhound investigate --access-key AKIAIOSFODNN7EXAMPLE[/]")


@app.command("ingest")
def ingest_cmd(
    paths: Annotated[list[Path], typer.Argument(help="Files or directories (S3 export, event history, JSONL).")],
    case: CaseOpt = DEFAULT_CASE,
    db: DbOpt = None,
    append: Annotated[bool, typer.Option(help="Add to the events already in the case.")] = False,
) -> None:
    """Load CloudTrail logs into a case."""
    _, con = _open(case, db, need_events=False)
    try:
        stats = ingest(con, paths, append=append)
    except FileNotFoundError as exc:
        raise _fail(f"no such file or directory: {exc}") from exc
    set_meta(con, "sources", [str(p) for p in paths])
    out.print(
        f"{stats.events:,} events ({stats.duplicates:,} duplicates dropped) from {stats.files:,} files "
        f"in {stats.seconds:.1f}s -> case {case!r}"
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


def _findings_table(findings: list[Finding], limit: int = 60, title: str = "Findings") -> Table:
    t = Table(title=f"{title} ({len(findings)})", expand=False)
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
def hunt(
    case: CaseOpt = DEFAULT_CASE,
    db: DbOpt = None,
    rules: Annotated[list[Path] | None, typer.Option("--rules", help="Extra native rule files/dirs.")] = None,
    sigma: Annotated[list[Path] | None, typer.Option("--sigma", help="Sigma rule files/dirs to import.")] = None,
    no_builtin: Annotated[bool, typer.Option("--no-builtin", help="Skip the built-in rules.")] = False,
    min_severity: Annotated[str, typer.Option(help="Hide findings below this severity.")] = "info",
    gap: Annotated[str, typer.Option(help="Smallest silence reported as a logging gap, e.g. 60m; 'off'.")] = "60m",
    json_out: Annotated[Path | None, typer.Option("--json", help="Write findings as JSON.")] = None,
) -> None:
    """Run every detection rule over a case, without a known seed."""
    _, con = _open(case, db)
    loaded = _load_all_rules(rules, sigma, builtin=not no_builtin)
    gaps = None if gap == "off" else parse_duration(gap)
    run = run_rules(con, loaded, gaps=gaps)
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
    return leads, notes


def _ensure_findings(con: duckdb.DuckDBPyConnection, rules: list[Rule]) -> list[Finding]:
    row = con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'findings'").fetchone()
    if row and row[0]:
        return load_findings(con)
    return run_rules(con, rules).findings


def _print_investigation(inv: Investigation, d: dict[str, Any], *, full: bool = False) -> None:
    """Terminal summary. The report has everything; this fits on one screen unless --full."""
    s = d["summary"]
    out.print()
    out.print(
        f"[bold]Blast radius[/] of {', '.join(d['seeds'])}: {s['events']} events "
        f"({s['success']} succeeded, [red]{s['failed']} denied[/]), {s['first_seen'][:16]} -> {s['last_seen'][:16]}"
    )
    t = Table(title="Trail: identities followed", box=box.SIMPLE_HEAD, title_justify="left")
    for col in ("Depth", "Identity", "How we got here", "Confidence", "Events", "Denied"):
        t.add_column(col, overflow="fold")
    for lr in d["leads"]:
        conf = lr["confidence"]
        if lr["kind"] == "principal" and ":assumed-role/" in lr["value"]:
            label = "role session " + lr["value"].split(":assumed-role/", 1)[1]
        else:
            label = lr["lead"] + (f" ({lr['session_name']})" if lr.get("session_name") else "")
        t.add_row(
            str(lr["depth"]),
            label,
            lr["via"],
            f"[{CONF_STYLE[conf]}]{conf}[/]",
            str(lr["event_count"]),
            str(lr["failed_count"]),
        )
    out.print(t)
    if d["correlated"]:
        names = ", ".join(c["actor"].rsplit("/", 1)[-1] for c in d["correlated"][:5])
        out.print(f"[dim]Weak correlation (same IP + user agent, low confidence, not merged): {names}[/]")
    top = inv.findings if full else [f for f in inv.findings if f.severity in {"critical", "high"}][:8]
    t = Table(title=f"Top findings ({len(top)} of {len(inv.findings)})", box=box.SIMPLE_HEAD, title_justify="left")
    for col in ("Severity", "Finding", "ATT&CK", "First seen (UTC)"):
        t.add_column(col, overflow="fold")
    for f in top:
        t.add_row(
            f"[{SEV_STYLE[f.severity]}]{f.severity}[/]",
            f.title,
            ", ".join(f.techniques),
            f.first_seen.strftime("%m-%d %H:%M:%S"),
        )
    out.print(t)
    revoke = d["revoke"] if full else d["revoke"][:12]
    t = Table(
        title=f"Revoke list ({len(d['revoke'])} items): undo all of this, not just the leaked key",
        box=box.SIMPLE_HEAD,
        title_justify="left",
    )
    for col in ("#", "What", "Confidence"):
        t.add_column(col, overflow="fold")
    if full:
        t.add_column("Command", overflow="fold")
    for i, r in enumerate(revoke, 1):
        row = [str(i), r["action"], r["confidence"]] + ([r["command"]] if full else [])
        t.add_row(*row)
    out.print(t)
    if len(d["revoke"]) > len(revoke):
        out.print(f"[dim]  +{len(d['revoke']) - len(revoke)} more; exact AWS CLI commands are in the report[/]")
    if d["logging"]["events"] or d["logging"]["gaps"]:
        tampering = ", ".join(f"{e['event']} {e['time'][11:19]}" for e in d["logging"]["events"])
        gaps = f"; {len(d['logging']['gaps'])} unexplained gap(s)" if d["logging"]["gaps"] else ""
        out.print(f"[bold red]Logging tampering:[/] {tampering}{gaps}")
    out.print("ATT&CK: " + (", ".join(s["techniques"]) or "-"))
    if d["skipped_leads"]:
        out.print("[yellow]Not followed (depth limit):[/] " + ", ".join(x["lead"] for x in d["skipped_leads"]))


def _write_reports(
    con: duckdb.DuckDBPyConnection,
    findings: list[Finding],
    rules: list[Rule],
    inv: Investigation | None,
    *,
    html: Path | None = None,
    md: Path | None = None,
    json_out: Path | None = None,
    stix: Path | None = None,
    title: str = "TrailHound investigation report",
    note: str | None = None,
) -> list[Path]:
    from .report import build
    from .report import render as rr
    from .report import stix as st

    data = build(con, findings, rules, inv, title=title, note=note)
    written = []
    for path, text in ((html, rr.html), (md, rr.markdown), (json_out, rr.to_json), (stix, st.dumps)):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text(data), encoding="utf-8")
            written.append(path)
    return written


@app.command()
def investigate(
    case: CaseOpt = DEFAULT_CASE,
    db: DbOpt = None,
    access_key: Annotated[list[str] | None, typer.Option("--access-key", help="Access key ID to start from.")] = None,
    principal: Annotated[list[str] | None, typer.Option("--principal", help="IAM user name, ARN, or 'root'.")] = None,
    ip: Annotated[list[str] | None, typer.Option("--ip", help="Source IP address to start from.")] = None,
    from_keyleak: Annotated[Path | None, typer.Option(help="keyleak investigate/sweep JSON to seed from.")] = None,
    keyleak_ips: Annotated[bool, typer.Option(help="Also seed keyleak's suspect IPs.")] = True,
    depth: Annotated[int, typer.Option(help="How many pivots deep to follow.")] = DEFAULT_MAX_DEPTH,
    since: Annotated[str | None, typer.Option(help="Ignore events before this time (ISO).")] = None,
    until: Annotated[str | None, typer.Option(help="Ignore events after this time (ISO).")] = None,
    correlation_window: Annotated[
        str, typer.Option(help="Window for weak IP + user-agent correlation, e.g. 30m.")
    ] = f"{int(DEFAULT_CORRELATION_WINDOW.total_seconds() // 60)}m",
    live: Annotated[bool, typer.Option(help="Fetch events from AWS (LookupEvents) with your own credentials.")] = False,
    profile: Annotated[str | None, typer.Option(help="AWS profile for --live (never the leaked key).")] = None,
    regions: Annotated[str, typer.Option(help="--live: 'all' enabled regions or a comma list.")] = "all",
    days: Annotated[int, typer.Option(help="--live: how many days back (max 90 for LookupEvents).")] = 90,
    trail_bucket: Annotated[str | None, typer.Option(help="--live: also read s3://bucket/prefix trail files.")] = None,
    report: Annotated[bool, typer.Option("--report/--no-report", help="Write report.html/.md/.json.")] = True,
    json_out: Annotated[Path | None, typer.Option("--json", help="Also write the investigation as JSON here.")] = None,
    full: Annotated[bool, typer.Option("--full", help="Print every finding and revoke command.")] = False,
) -> None:
    """Blast radius of a key, principal or IP: follow every credential and identity it led to."""
    leads, notes = _seeds(access_key, principal, ip, from_keyleak, keyleak_ips)
    if not leads:
        raise _fail("give at least one of --access-key, --principal, --ip or --from-keyleak")
    folder, con = _open(case, db, need_events=not live)
    if live:
        from .live import LiveError, LiveSource, fetch_for_investigation, session_for

        try:
            source = LiveSource(session_for(profile), regions=regions.split(","), days=days)
            res = fetch_for_investigation(con, source, leads, max_depth=depth, trail_bucket=trail_bucket)
        except LiveError as exc:
            raise _fail(str(exc)) from exc
        set_meta(
            con,
            "live",
            {
                "account": res.account,
                "regions": res.regions,
                "api_calls": res.api_calls,
                "events": res.events,
                "days": days,
                "at": datetime.now(UTC).isoformat(),
            },
        )
        out.print(
            f"live: account {res.account}, {len(res.regions)} region(s), {res.api_calls} API calls, "
            f"{res.events} events fetched in {res.rounds} round(s); cached in the case"
        )
        try:
            require_events(con)
        except RuntimeError as exc:
            raise _fail("no events found for these identities in the lookback window") from exc
    for n in notes:
        console.print(f"[dim]{n}[/]")
    rules = load_rules()
    findings = _ensure_findings(con, rules)
    window = timedelta(seconds=parse_duration(correlation_window))
    inv = Investigator(
        con, max_depth=depth, since=_dt(since), until=_dt(until), findings=findings, correlation_window=window
    ).run(leads)
    d = inv.to_dict()
    _print_investigation(inv, d, full=full)
    set_meta(con, "seeds", [[lead.kind, lead.value] for lead in leads])
    if json_out:
        json_out.write_text(json.dumps(d, indent=2, default=str), encoding="utf-8")
        out.print(f"investigation written to {json_out}")
    if report:
        note = " ".join(notes) or None
        written = _write_reports(
            con,
            findings,
            rules,
            inv,
            html=folder / "report.html",
            md=folder / "report.md",
            json_out=folder / "report.json",
            note=note,
        )
        out.print(f"\n[bold]Report:[/] {written[0].resolve()}")


@app.command()
def report(
    case: CaseOpt = DEFAULT_CASE,
    db: DbOpt = None,
    access_key: Annotated[list[str] | None, typer.Option("--access-key")] = None,
    principal: Annotated[list[str] | None, typer.Option("--principal")] = None,
    ip: Annotated[list[str] | None, typer.Option("--ip")] = None,
    from_keyleak: Annotated[Path | None, typer.Option(help="keyleak investigate/sweep JSON to seed from.")] = None,
    keyleak_ips: Annotated[bool, typer.Option(help="Also seed keyleak's suspect IPs.")] = True,
    depth: Annotated[int, typer.Option()] = DEFAULT_MAX_DEPTH,
    html: Annotated[Path | None, typer.Option(help="HTML report (default: cases/<case>/report.html).")] = None,
    md: Annotated[Path | None, typer.Option(help="Markdown report.")] = None,
    json_out: Annotated[Path | None, typer.Option("--json", help="Report data as JSON (documented).")] = None,
    stix: Annotated[Path | None, typer.Option(help="STIX 2.1 bundle.")] = None,
    title: Annotated[str, typer.Option()] = "TrailHound investigation report",
    note: Annotated[str | None, typer.Option(help="A line shown at the top of the report.")] = None,
) -> None:
    """Write HTML / Markdown / JSON / STIX reports. Without seeds, reuses the case's last investigation."""
    folder, con = _open(case, db)
    if not any([html, md, json_out, stix]):
        html = folder / "report.html"
    rules = load_rules()
    findings = _ensure_findings(con, rules)
    leads, notes = _seeds(access_key, principal, ip, from_keyleak, keyleak_ips)
    if not leads:
        leads = [Lead(k, v) for k, v in (get_meta(con, "seeds") or [])]
    inv = Investigator(con, max_depth=depth, findings=findings).run(leads) if leads else None
    note = " ".join([note or "", *notes]).strip() or None
    written = _write_reports(
        con, findings, rules, inv, html=html, md=md, json_out=json_out, stix=stix, title=title, note=note
    )
    for p in written:
        out.print(f"wrote {p}")


@app.command()
def sessions(
    case: CaseOpt = DEFAULT_CASE,
    db: DbOpt = None,
    actor: Annotated[str | None, typer.Option(help="Only sessions whose actor contains this text.")] = None,
    limit: Annotated[int, typer.Option()] = 30,
) -> None:
    """Reconstructed sessions (actor + IP + user agent, split on 30-minute gaps)."""
    _, con = _open(case, db)
    where, params = ("WHERE actor ILIKE ?", [f"%{actor}%"]) if actor else ("", [])
    rows = con.execute(
        f"""SELECT session_id, principal_name, source_ip, started, ended, n_events, n_failed, n_distinct_actions
            FROM sessions {where} ORDER BY n_failed DESC, n_events DESC LIMIT {int(limit)}""",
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


@rules_app.command("test")
def rules_test(
    rules: Annotated[list[Path] | None, typer.Option("--rules", help="Extra rule files/dirs to test.")] = None,
    seed: Annotated[int, typer.Option(help="Simulator seed.")] = 42,
) -> None:
    """Run every rule on simulated attacks and on the same week without attacks; report hits and noise."""
    import tempfile

    from .ingest import connect
    from .simulate import simulate as run_sim

    loaded = _load_all_rules(rules, None)
    results: dict[str, dict[str, int]] = {r.id: {"tp": 0, "fp": 0, "fp_base": 0} for r in loaded}
    missing: list[str] = []
    errors: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="trailhound-rules-") as td:
        scenario_sets: list[tuple[str, tuple[str, ...]]] = [
            ("attack", ("leaked-key", "imds", "root")),
            ("baseline", ()),
        ]
        for label, scen in scenario_sets:
            sim = run_sim(Path(td) / label, seed=seed, scenarios=scen)
            con = connect()
            ingest(con, [Path(td) / label])
            run = run_rules(con, loaded, store=False, gaps=None)
            errors.update(run.errors)
            attack = {e for lab in sim.labels for e in lab.event_ids}
            for f in run.findings:
                if label == "baseline":
                    results[f.rule_id]["fp_base"] += 1
                else:
                    results[f.rule_id]["tp" if attack.intersection(f.event_ids) else "fp"] += 1
            for lab in sim.labels:
                ids = set(lab.event_ids)
                got = {t for f in run.findings if ids.intersection(f.event_ids) for t in f.techniques}
                missing += [f"{lab.id}: {t}" for t in lab.expected_techniques if t not in got]
            con.close()
    t = Table(title=f"rules test (seed {seed})")
    for col in ("Rule", "Severity", "Fires on attacks", "Other hits (attack week)", "Hits on baseline only"):
        t.add_column(col)
    for r in loaded:
        res = results[r.id]
        t.add_row(r.id, r.severity, str(res["tp"]), str(res["fp"]), str(res["fp_base"]))
    out.print(t)
    for rid, err in errors.items():
        console.print(f"[red]{rid} failed:[/] {err}")
    if missing:
        console.print("[red]expected techniques not detected:[/] " + ", ".join(missing))
    if errors or missing:
        raise typer.Exit(1)
    out.print("all rules compiled and ran; every scenario's expected ATT&CK techniques were detected")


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
    """Simulate, ingest, hunt, investigate the leaked key and write the demo site (landing page + report)."""
    import tempfile

    from .ingest import connect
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
