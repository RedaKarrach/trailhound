"""Rule model and loaders for native YAML rules and imported Sigma rules."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .compiler import UnsupportedFeature, compile_detection, field_sql

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_WEIGHT = {"info": 0, "low": 1, "medium": 3, "high": 7, "critical": 12}
SIGMA_LEVELS = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
_DURATION = re.compile(r"^(\d+)\s*([smhd])$")


class RuleError(ValueError):
    pass


def parse_duration(value: str | int) -> int:
    """'10m' -> 600 seconds."""
    if isinstance(value, int):
        return value
    m = _DURATION.match(str(value).strip())
    if not m:
        raise RuleError(f"bad duration {value!r}; use e.g. 30s, 10m, 2h, 1d")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


@dataclass
class Aggregate:
    type: str  # burst | new_value
    window: int = 600
    min_count: int = 1
    distinct_field: str | None = None
    min_distinct: int = 0
    field: str | None = None  # new_value: the field whose new values are flagged
    learning: int = 172800

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Aggregate:
        kind = d.get("type", "burst")
        if kind not in {"burst", "new_value"}:
            raise RuleError(f"aggregate.type must be burst or new_value, got {kind!r}")
        distinct = d.get("min_distinct") or {}
        agg = cls(
            type=kind,
            window=parse_duration(d.get("window", "10m")),
            min_count=int(d.get("min_count", 1)),
            distinct_field=distinct.get("field") if isinstance(distinct, dict) else None,
            min_distinct=int(distinct.get("count", 0)) if isinstance(distinct, dict) else 0,
            field=d.get("field"),
            learning=parse_duration(d.get("learning", "48h")),
        )
        if kind == "new_value" and not agg.field:
            raise RuleError("aggregate.type new_value needs `field`")
        return agg


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    description: str
    detection: dict[str, Any]
    attack: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    where: str | None = None
    aggregate: Aggregate | None = None
    group_by: list[str] = field(default_factory=lambda: ["actor"])
    cluster_gap: int = 3600
    false_positives: list[str] = field(default_factory=list)
    remediation: list[str] = field(default_factory=list)
    source: str = "native"
    path: str | None = None

    def condition_sql(self) -> str:
        sql = compile_detection(self.detection)
        if self.where:
            sql = f"({sql}) AND ({self.where})"
        return sql

    def group_sql(self) -> str:
        parts = [f"coalesce(CAST({field_sql(f)} AS VARCHAR), '-')" for f in self.group_by]
        return parts[0] if len(parts) == 1 else "concat_ws(' | ', " + ", ".join(parts) + ")"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "attack": self.attack,
            "tactics": self.tactics,
            "references": self.references,
            "source": self.source,
            "false_positives": self.false_positives,
            "remediation": self.remediation,
        }


def _as_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v]
    return [str(v)]


def rule_from_dict(d: dict[str, Any], path: str | None = None) -> Rule:
    if "logsource" in d and "detection" in d and "id" in d and "attack" not in d and "severity" not in d:
        return sigma_from_dict(d, path)
    for key in ("id", "title", "severity", "description", "detection"):
        if key not in d:
            raise RuleError(f"{path or 'rule'}: missing `{key}`")
    sev = str(d["severity"]).lower()
    if sev not in SEVERITIES:
        raise RuleError(f"{d['id']}: severity must be one of {', '.join(SEVERITIES)}")
    rule = Rule(
        id=str(d["id"]),
        title=str(d["title"]),
        severity=sev,
        description=" ".join(str(d["description"]).split()),
        detection=d["detection"],
        attack=_as_list(d.get("attack")),
        tactics=_as_list(d.get("tactics")),
        references=_as_list(d.get("references")),
        where=d.get("where"),
        aggregate=Aggregate.from_dict(d["aggregate"]) if d.get("aggregate") else None,
        group_by=_as_list(d.get("group_by")) or ["actor"],
        cluster_gap=parse_duration(d.get("cluster_gap", "1h")),
        false_positives=_as_list(d.get("false_positives")),
        remediation=_as_list(d.get("remediation")),
        source="native",
        path=path,
    )
    try:
        rule.condition_sql()
        rule.group_sql()
    except UnsupportedFeature as exc:
        raise RuleError(f"{rule.id}: {exc}") from exc
    return rule


def sigma_from_dict(d: dict[str, Any], path: str | None = None) -> Rule:
    """Translate one Sigma rule. Raises UnsupportedFeature when it cannot be translated faithfully."""
    logsource = d.get("logsource") or {}
    if str(logsource.get("product", "")).lower() != "aws" or str(logsource.get("service", "")).lower() != "cloudtrail":
        raise UnsupportedFeature("logsource must be product: aws, service: cloudtrail")
    detection = d.get("detection")
    if not isinstance(detection, dict):
        raise UnsupportedFeature("missing detection block")
    tags = [str(t).lower() for t in d.get("tags", []) or []]
    attack = [t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
    tactics = [
        t.split(".", 1)[1].replace("_", "-")
        for t in tags
        if t.startswith("attack.")
        and not re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)
        and not re.fullmatch(r"attack\.[gs]\d{4}", t)
    ]
    rid = str(d.get("id") or "sigma-" + hashlib.sha1(str(d.get("title")).encode()).hexdigest()[:10])
    rule = Rule(
        id=f"SIGMA-{rid}",
        title=str(d.get("title", rid)),
        severity=SIGMA_LEVELS.get(str(d.get("level", "medium")).lower(), "medium"),
        description=" ".join(str(d.get("description", "")).split()),
        detection=detection,
        attack=attack,
        tactics=tactics,
        references=_as_list(d.get("references")),
        false_positives=_as_list(d.get("falsepositives")),
        source="sigma",
        path=path,
    )
    rule.condition_sql()
    return rule


def load_file(path: Path) -> list[Rule]:
    docs = [x for x in yaml.safe_load_all(path.read_text(encoding="utf-8")) if x]
    return [rule_from_dict(doc, str(path)) for doc in docs]


def builtin_rules_dir() -> Path:
    return Path(str(resources.files("trailhound") / "rules"))


def load_rules(paths: list[Path] | None = None, *, builtin: bool = True) -> list[Rule]:
    """Load native rules (and Sigma rules, detected by shape) from files or directories."""
    targets: list[Path] = [builtin_rules_dir()] if builtin else []
    targets += paths or []
    rules: list[Rule] = []
    seen: set[str] = set()
    for t in targets:
        files = sorted(t.rglob("*.y*ml")) if t.is_dir() else [t]
        for f in files:
            for rule in load_file(f):
                if rule.id in seen:
                    raise RuleError(f"duplicate rule id {rule.id} ({f})")
                seen.add(rule.id)
                rules.append(rule)
    return rules


@dataclass
class SigmaReport:
    loaded: list[Rule] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)


def load_sigma(paths: list[Path]) -> SigmaReport:
    """Load Sigma rules, keeping the AWS CloudTrail ones that translate and explaining the rest."""
    report = SigmaReport()
    for t in paths:
        files = sorted(t.rglob("*.y*ml")) if t.is_dir() else [t]
        for f in files:
            try:
                docs = [x for x in yaml.safe_load_all(f.read_text(encoding="utf-8")) if x]
            except yaml.YAMLError as exc:
                report.skipped.append((str(f), f"invalid YAML: {exc}"))
                continue
            for doc in docs:
                if not isinstance(doc, dict):
                    report.skipped.append((str(f), "not a mapping"))
                    continue
                if "correlation" in doc or doc.get("action"):
                    report.skipped.append((str(f), "correlation/meta rules are not supported"))
                    continue
                try:
                    report.loaded.append(sigma_from_dict(doc, str(f)))
                except UnsupportedFeature as exc:
                    report.skipped.append((str(f), str(exc)))
    return report
