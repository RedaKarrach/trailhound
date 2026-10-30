"""Read keyleak's output and turn it into TrailHound investigation seeds.

keyleak (https://github.com/RedaKarrach/keyleak) investigates a leaked key live, through
CloudTrail LookupEvents (last 90 days, management events only). It writes:

  * `keyleak investigate <KEY> --json`    -> stdout, {"kind": "investigate", ...}
  * ~/.keyleak/last_investigate.json      -> the same document, saved after every run
  * `keyleak sweep --json` / last_sweep.json -> {"kind": "sweep", "resources": [...]}

TrailHound takes either file and scopes an offline investigation over trail archives
(S3 exports, which can reach further back than 90 days and include data events).
Nothing in keyleak is changed; this module only reads its documented JSON.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .investigate import Lead


class KeyleakFormatError(ValueError):
    pass


@dataclass
class Handoff:
    kind: str
    leads: list[Lead] = field(default_factory=list)
    window_start: datetime | None = None
    window_end: datetime | None = None
    first_flag_time: datetime | None = None
    verdict: str | None = None
    notes: list[str] = field(default_factory=list)


def _dt(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.replace(tzinfo=None) if t.tzinfo else t


def _lead(identity: dict[str, Any]) -> Lead | None:
    kind, value = identity.get("kind"), identity.get("value")
    if not isinstance(value, str) or not value:
        return None
    if kind == "AccessKeyId":
        return Lead("access_key", value)
    if kind == "Username":
        return Lead("user", value)
    return None


def from_dict(data: dict[str, Any], *, include_ips: bool = True) -> Handoff:
    kind = data.get("kind")
    if kind == "investigate":
        h = Handoff(
            kind="investigate",
            verdict=data.get("verdict"),
            window_start=_dt(data.get("window_start")),
            window_end=_dt(data.get("window_end")),
            first_flag_time=_dt(data.get("first_flag_time")),
        )
        seen: set[Lead] = set()
        candidates = [data.get("root") or {}] + [r.get("identity") or {} for r in data.get("reports", [])]
        for skipped in data.get("skipped_pivots", []):
            label = str(skipped.get("identity", ""))
            if label.startswith("key "):
                candidates.append({"kind": "AccessKeyId", "value": label[4:]})
            elif label.startswith("user "):
                candidates.append({"kind": "Username", "value": label[5:]})
        for ident in candidates:
            lead = _lead(ident)
            if lead and lead not in seen:
                seen.add(lead)
                h.leads.append(lead)
        if include_ips:
            for ip in data.get("suspect_ips", []) or []:
                lead = Lead("ip", str(ip))
                if lead not in seen:
                    seen.add(lead)
                    h.leads.append(lead)
        if not h.leads:
            raise KeyleakFormatError("keyleak investigate output has no root key or identities")
        h.notes.append(
            f"keyleak verdict: {h.verdict}; it searched {data.get('lookback_days', '?')} days of "
            "CloudTrail event history. TrailHound searches whatever trail files you loaded."
        )
        return h
    if kind == "sweep":
        h = Handoff(kind="sweep", window_start=_dt(data.get("since")))
        for res in data.get("resources", []) or []:
            rkind, rid = res.get("kind", ""), res.get("resource_id")
            if not rid:
                continue
            if rkind == "IAM access key":
                h.leads.append(Lead("access_key", str(rid)))
            elif rkind == "IAM user":
                h.leads.append(Lead("user", str(rid)))
        h.notes.append("Seeded from keyleak sweep: IAM users and keys created after --since.")
        if not h.leads:
            raise KeyleakFormatError("keyleak sweep output lists no IAM users or keys to investigate")
        return h
    raise KeyleakFormatError(f"not a keyleak investigate/sweep document (kind={kind!r})")


def load(path: Path, *, include_ips: bool = True) -> Handoff:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise KeyleakFormatError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise KeyleakFormatError("keyleak output must be a JSON object")
    return from_dict(data, include_ips=include_ips)
