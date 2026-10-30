"""Measure ingest + detection on a large synthetic dataset and record the machine it ran on.

    python scripts/benchmark.py --events 1000000 --out bench/

Writes bench/benchmark.json and prints a Markdown table. Generation time is reported
separately: it is not part of what an investigator waits for.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

import duckdb

from trailhound import __version__
from trailhound.detect.engine import run_rules
from trailhound.detect.rules import load_rules
from trailhound.ingest import connect, ingest
from trailhound.investigate import Investigator, Lead
from trailhound.simulate import simulate


def machine() -> dict[str, object]:
    info: dict[str, object] = {
        "os": platform.platform(),
        "python": platform.python_version(),
        "duckdb": duckdb.__version__,
        "trailhound": __version__,
        "logical_cpus": os.cpu_count(),
        "cpu": platform.processor(),
    }
    try:
        if sys.platform == "win32":
            ps = (
                "$p=Get-CimInstance Win32_Processor; $c=Get-CimInstance Win32_ComputerSystem;"
                '"$($p.Name.Trim())|$($p.NumberOfCores)|$([math]::Round($c.TotalPhysicalMemory/1GB,1))"'
            )
            exe = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            out = subprocess.run([str(exe), "-NoProfile", "-Command", ps], capture_output=True, text=True).stdout
            name, cores, ram = out.strip().split("|")
            info.update(cpu=name, physical_cores=int(cores), ram_gb=float(ram))
        elif sys.platform == "linux":
            text = Path("/proc/cpuinfo").read_text()
            info["cpu"] = next(line.split(":", 1)[1].strip() for line in text.splitlines() if "model name" in line)
            mem = Path("/proc/meminfo").read_text().split()[1]
            info["ram_gb"] = round(int(mem) / 1024 / 1024, 1)
    except (OSError, ValueError, StopIteration):
        pass
    return info


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=1_000_000)
    ap.add_argument("--out", type=Path, default=Path("bench"))
    ap.add_argument("--keep", action="store_true", help="Reuse logs already generated in --out/logs.")
    args = ap.parse_args()
    logs, db = args.out / "logs", args.out / "bench.duckdb"
    result: dict[str, object] = {"machine": machine(), "target_events": args.events}

    if not (args.keep and (logs / "ground_truth.json").exists()):
        t = time.perf_counter()
        sim = simulate(logs, seed=42, target_events=args.events)
        result["generate_seconds"] = round(time.perf_counter() - t, 1)
        result["files"] = sim.files
    truth = json.loads((logs / "ground_truth.json").read_text(encoding="utf-8"))
    db.unlink(missing_ok=True)
    con = connect(db)

    t = time.perf_counter()
    stats = ingest(con, [logs])
    result["ingest_seconds"] = round(time.perf_counter() - t, 1)
    result["events"] = stats.events
    result["files"] = stats.files

    rules = load_rules()
    t = time.perf_counter()
    run = run_rules(con, rules)
    result["detect_seconds"] = round(time.perf_counter() - t, 1)
    result["rules"] = len(rules)
    result["findings"] = len(run.findings)
    slowest = sorted(run.timings.items(), key=lambda kv: -kv[1])[:3]
    result["slowest_rules"] = {k: round(v, 2) for k, v in slowest}

    key = next(s for s in truth["scenarios"] if s["id"] == "leaked-iam-user-key")["access_keys"][0]
    t = time.perf_counter()
    inv = Investigator(con, findings=run.findings).run([Lead("access_key", key)])
    inv.to_dict()
    result["investigate_seconds"] = round(time.perf_counter() - t, 2)
    result["investigation_events"] = len(inv.events)
    attack = {e for s in truth["scenarios"] for e in s["event_ids"]}
    flagged = {e for f in run.findings for e in f.event_ids}
    result["attack_events_flagged"] = f"{len(attack & flagged)}/{len(attack)}"
    con.close()
    result["db_mb"] = round(db.stat().st_size / 1024 / 1024, 1)

    (args.out / "benchmark.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    m = result["machine"]
    assert isinstance(m, dict)
    print(json.dumps(result, indent=2))
    print()
    print("| Step | Time |")
    print("| --- | --- |")
    print(
        f"| Ingest {result['events']:,} events from {result['files']:,} gzipped S3-layout files | "
        f"{result['ingest_seconds']} s |"
    )
    print(f"| Run {result['rules']} rules | {result['detect_seconds']} s |")
    print(f"| Investigate the leaked key (recursive pivots) | {result['investigate_seconds']} s |")
    print(
        f"\nMachine: {m.get('cpu')} ({m.get('physical_cores')} cores / {m.get('logical_cpus')} threads), "
        f"{m.get('ram_gb')} GB RAM, {m.get('os')}, Python {m.get('python')}, DuckDB {m.get('duckdb')}"
    )


if __name__ == "__main__":
    main()
