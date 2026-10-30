"""Deterministic generator of realistic CloudTrail logs with labelled attack scenarios."""

from __future__ import annotations

import gzip
import json
import random
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .model import ACCOUNT_ID
from .scenarios import SCENARIOS, Label
from .world import World

Event = dict[str, Any]
FORMATS = ("s3", "jsonl", "json", "event-history")
DEFAULT_START = datetime(2026, 10, 5, tzinfo=UTC)  # a Monday
# A fleet web server produces roughly this many events per simulated day.
EVENTS_PER_INSTANCE_DAY = 340
S3_FLUSH_EVENTS = 150_000


@dataclass
class SimResult:
    out: Path
    events: int
    files: int
    labels: list[Label] = field(default_factory=list)
    ground_truth: Path | None = None


def generate(
    seed: int = 42,
    start: datetime = DEFAULT_START,
    days: int = 7,
    scenarios: Sequence[str] = tuple(SCENARIOS),
    target_events: int | None = None,
) -> tuple[Iterator[list[Event]], list[Label]]:
    """Return an iterator of event chunks plus the labels of the injected scenarios.

    Generation order is fixed (baseline, then every scenario, then fleet padding) so the
    baseline is byte-identical whether or not scenarios are injected. That is what lets
    the false-positive measurement compare like with like.
    """
    unknown = set(scenarios) - set(SCENARIOS)
    if unknown:
        raise ValueError(f"unknown scenario(s): {', '.join(sorted(unknown))}; choose from {', '.join(SCENARIOS)}")
    world = World(seed=seed, start=start, days=days)
    chunks: list[list[Event]] = list(world.baseline())
    labels: list[Label] = []
    for name, fn in SCENARIOS.items():
        events, label = fn(world)
        if name in scenarios and days >= 6:
            chunks.append(events)
            labels.append(label)
    produced = sum(len(c) for c in chunks)

    def stream() -> Iterator[list[Event]]:
        yield from chunks
        if target_events and target_events > produced:
            n = -(-(target_events - produced) // (EVENTS_PER_INSTANCE_DAY * days))
            yield from world.fleet(n)

    return stream(), labels


def _s3_key(region: str, t: str, rng: random.Random) -> str:
    y, m, d = t[0:4], t[5:7], t[8:10]
    stamp = f"{y}{m}{d}T{t[11:13]}{t[14:16]}Z"
    unique = "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", k=16))
    return (
        f"AWSLogs/{ACCOUNT_ID}/CloudTrail/{region}/{y}/{m}/{d}/"
        f"{ACCOUNT_ID}_CloudTrail_{region}_{stamp}_{unique}.json.gz"
    )


def write_s3(out: Path, chunks: Iterable[list[Event]], seed: int) -> tuple[int, int]:
    """CloudTrail's S3 delivery layout: one gzipped {"Records": [...]} file per region and hour."""
    rng = random.Random(seed ^ 0x5EED)
    n_events = n_files = 0
    buffer: list[Event] = []

    def flush() -> None:
        nonlocal n_events, n_files
        groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
        for ev in buffer:
            groups[(ev["awsRegion"], ev["eventTime"][:13])].append(ev)
        for (region, _hour), evs in sorted(groups.items()):
            evs.sort(key=lambda e: e["eventTime"])
            path = out / _s3_key(region, evs[0]["eventTime"][:14] + "00", rng)
            path.parent.mkdir(parents=True, exist_ok=True)
            with gzip.open(path, "wt", encoding="utf-8", compresslevel=5) as fh:
                json.dump({"Records": evs}, fh, separators=(",", ":"))
            n_events += len(evs)
            n_files += 1
        buffer.clear()

    # Buffer chunks so large runs produce a few files per region and hour, like real delivery.
    for chunk in chunks:
        buffer.extend(chunk)
        if len(buffer) >= S3_FLUSH_EVENTS:
            flush()
    flush()
    return n_events, n_files


def write_jsonl(out: Path, chunks: Iterable[list[Event]]) -> tuple[int, int]:
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    with (out / "events.jsonl").open("w", encoding="utf-8") as fh:
        for chunk in chunks:
            for ev in sorted(chunk, key=lambda e: e["eventTime"]):
                fh.write(json.dumps(ev, separators=(",", ":")))
                fh.write("\n")
                n += 1
    return n, 1


def write_json(out: Path, chunks: Iterable[list[Event]]) -> tuple[int, int]:
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    with (out / "events.json").open("w", encoding="utf-8") as fh:
        fh.write('{"Records":[')
        for chunk in chunks:
            for ev in sorted(chunk, key=lambda e: e["eventTime"]):
                if n:
                    fh.write(",\n")
                fh.write(json.dumps(ev, separators=(",", ":")))
                n += 1
        fh.write("]}\n")
    return n, 1


def to_lookup_event(ev: Event) -> dict[str, Any]:
    """Shape of one item in `aws cloudtrail lookup-events` output (event history)."""
    ident = ev.get("userIdentity") or {}
    name = ident.get("userName") or (ident.get("arn") or "").rsplit("/", 1)[-1] or None
    resources = [{"ResourceType": r.get("type"), "ResourceName": r.get("ARN")} for r in ev.get("resources", [])]
    item: dict[str, Any] = {
        "EventId": ev["eventID"],
        "EventName": ev["eventName"],
        "ReadOnly": str(ev.get("readOnly", False)).lower(),
        "EventTime": ev["eventTime"].replace("Z", "+00:00"),
        "EventSource": ev["eventSource"],
        "Resources": resources,
        "CloudTrailEvent": json.dumps(ev, separators=(",", ":")),
    }
    if ident.get("accessKeyId"):
        item["AccessKeyId"] = ident["accessKeyId"]
    if name:
        item["Username"] = name
    return item


def write_event_history(out: Path, chunks: Iterable[list[Event]]) -> tuple[int, int]:
    """Event history as returned by `aws cloudtrail lookup-events` (newest first, CloudTrailEvent as a string)."""
    out.mkdir(parents=True, exist_ok=True)
    events = [e for chunk in chunks for e in chunk if e.get("eventCategory") != "Data"]
    events.sort(key=lambda e: e["eventTime"], reverse=True)
    with (out / "event-history.json").open("w", encoding="utf-8") as fh:
        json.dump({"Events": [to_lookup_event(e) for e in events]}, fh, separators=(",", ":"))
    return len(events), 1


def simulate(
    out: Path,
    *,
    seed: int = 42,
    start: datetime = DEFAULT_START,
    days: int = 7,
    scenarios: Sequence[str] = tuple(SCENARIOS),
    fmt: str = "s3",
    target_events: int | None = None,
) -> SimResult:
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {', '.join(FORMATS)}")
    out.mkdir(parents=True, exist_ok=True)
    chunks, labels = generate(seed=seed, start=start, days=days, scenarios=scenarios, target_events=target_events)
    if fmt == "s3":
        n, files = write_s3(out, chunks, seed)
    elif fmt == "jsonl":
        n, files = write_jsonl(out, chunks)
    elif fmt == "json":
        n, files = write_json(out, chunks)
    else:
        n, files = write_event_history(out, chunks)
    truth = out / "ground_truth.json"
    truth.write_text(
        json.dumps(
            {
                "generator": "trailhound simulate",
                "seed": seed,
                "start": start.isoformat(),
                "days": days,
                "format": fmt,
                "events": n,
                "scenarios": [lab.to_dict() for lab in labels],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return SimResult(out=out, events=n, files=files, labels=labels, ground_truth=truth)


__all__ = ["DEFAULT_START", "FORMATS", "SCENARIOS", "Label", "SimResult", "generate", "simulate"]
