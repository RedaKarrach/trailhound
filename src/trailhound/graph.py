"""Attack-path graph: identities, keys, IPs and resources as nodes, actions as edges.

Output is Cytoscape.js "elements" JSON. Edges between the same two nodes are merged
and carry the list of actions with counts, success/failure and first/last time.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import TYPE_CHECKING, Any

from .resources import extract

if TYPE_CHECKING:
    from .investigate import Investigation

MAX_EDGES = 400


def _iso(t: datetime) -> str:
    return t.isoformat() + "Z"


def _short_identity(actor: str) -> str:
    if actor.endswith(":root"):
        return "root"
    if ":assumed-role/" in actor:
        return "role " + actor.split(":assumed-role/", 1)[1]
    if ":user/" in actor:
        return "user " + actor.rsplit("/", 1)[1]
    return actor


def build(inv: Investigation) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    suspicious_ips = {ip for f in inv.findings for ip in f.source_ips}

    def node(nid: str, label: str, kind: str, **extra: Any) -> str:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "kind": kind, **extra}
        return nid

    rank = {"high": 2, "medium": 1, "low": 0}
    lead_conf = {lr.lead.label: lr.confidence for lr in inv.leads}

    def edge(src: str, dst: str, kind: str, action: str, ok: bool, t: datetime, confidence: str = "high") -> None:
        e = edges.setdefault(
            (src, dst, kind),
            {
                "source": src,
                "target": dst,
                "kind": kind,
                "actions": Counter(),
                "success": 0,
                "failed": 0,
                "first": t,
                "last": t,
                "confidence": confidence,
            },
        )
        if rank[confidence] > rank[e["confidence"]]:
            e["confidence"] = confidence
        e["actions"][action] += 1
        e["success" if ok else "failed"] += 1
        e["first"] = min(e["first"], t)
        e["last"] = max(e["last"], t)

    for ev in inv.events:
        conf = lead_conf.get(ev.get("_lead") or "", "high")
        actor = ev["actor"] or "unknown"
        ident = node(f"id:{actor}", _short_identity(actor), "identity", arn=actor)
        src = ident
        if ev["access_key_id"]:
            key = ev["access_key_id"]
            src = node(f"key:{key}", key, "key", temporary=key.startswith("ASIA"))
            edge(src, ident, "belongs-to", "belongs to", True, ev["event_time"], conf)
        ip = ev["source_ip"] or "-"
        if not ip.endswith(".amazonaws.com") and not ip.startswith("AWS Internal"):
            ipn = node(f"ip:{ip}", ip, "ip", suspicious=ip in suspicious_ips)
            edge(ipn, src, "used-from", "request", True, ev["event_time"], conf)
        targets = extract(ev["event_source"], ev["request_parameters"], ev["resources"])
        if not targets:
            service = (ev["event_source"] or "unknown").split(".", 1)[0]
            targets = [("service", service)]
        for rtype, name in targets:
            rid = node(f"res:{rtype}:{name}", name, "resource", rtype=rtype)
            edge(src, rid, "action", ev["event_name"], bool(ev["success"]), ev["event_time"], conf)

    # Pivots: the credential that created a lead points at the lead's own node.
    by_id = {e["event_id"]: e for e in inv.events}
    for lr in inv.leads:
        if not lr.via_event_id or lr.via_event_id not in by_id:
            continue
        ev = by_id[lr.via_event_id]
        src = f"key:{ev['access_key_id']}" if ev["access_key_id"] else f"id:{ev['actor']}"
        lead = lr.lead
        if lead.kind == "access_key":
            dst = node(f"key:{lead.value}", lead.value, "key", temporary=lead.value.startswith("ASIA"))
        elif lead.kind == "principal":
            dst = node(f"id:{lead.value}", _short_identity(lead.value), "identity", arn=lead.value)
        else:
            account = ev.get("recipient_account_id") or ""
            arn = f"arn:aws:iam::{account}:user/{lead.value}"
            dst = node(f"id:{arn}", f"user {lead.value}", "identity", arn=arn)
        nodes[dst]["created"] = True
        nodes[dst]["confidence"] = lr.confidence
        edge(src, dst, "pivot", lr.via.split(" ", 1)[0], True, ev["event_time"], lr.confidence)

    # Privilege changes: who changed whose permissions or trust policy.
    for p in inv.privilege_changes():
        src = f"key:{p['by_key']}" if p["by_key"] else f"id:{p['by']}"
        account = next((e.get("recipient_account_id") for e in inv.events if e["event_id"] == p["event_id"]), "")
        kind_path = {"user": "user", "role": "role", "group": "group"}[p["target_kind"]]
        arn = f"arn:aws:iam::{account}:{kind_path}/{p['target']}"
        dst = node(f"id:{arn}", f"{kind_path} {p['target']}", "identity", arn=arn)
        when = datetime.fromisoformat(str(p["time"]).removesuffix("Z"))
        edge(src, dst, "privilege", p["event"], True, when, "high")

    # Weak correlation: same IP + user agent, never merged; drawn as low-confidence edges.
    for c in inv.correlated:
        ipn = node(f"ip:{c['source_ip']}", c["source_ip"], "ip")
        dst = node(f"id:{c['actor']}", _short_identity(c["actor"]), "identity", arn=c["actor"], correlated=True)
        when = datetime.fromisoformat(str(c["first"]).removesuffix("Z"))
        for _ in range(int(c["events"])):
            edge(ipn, dst, "correlated", "same IP + user agent", True, when, "low")

    for lr in inv.leads:
        if lr.depth == 0:
            for nid in (f"key:{lr.lead.value}", f"ip:{lr.lead.value}", f"id:{lr.lead.value}"):
                if nid in nodes:
                    nodes[nid]["seed"] = True

    ranked = sorted(
        edges.values(), key=lambda e: (e["kind"] not in {"pivot", "privilege"}, -(e["success"] + e["failed"]))
    )
    kept = ranked[:MAX_EDGES]
    used = {e["source"] for e in kept} | {e["target"] for e in kept}
    elements_nodes = [{"data": n} for nid, n in nodes.items() if nid in used]
    elements_edges = []
    for i, e in enumerate(kept):
        actions = e["actions"].most_common()
        label = actions[0][0] if len(actions) == 1 else f"{actions[0][0]} +{len(actions) - 1}"
        elements_edges.append(
            {
                "data": {
                    "id": f"e{i}",
                    "source": e["source"],
                    "target": e["target"],
                    "kind": e["kind"],
                    "confidence": e["confidence"],
                    "label": label,
                    "actions": dict(actions),
                    "success": e["success"],
                    "failed": e["failed"],
                    "first": _iso(e["first"]),
                    "last": _iso(e["last"]),
                }
            }
        )
    return {"nodes": elements_nodes, "edges": elements_edges, "truncated": len(edges) > MAX_EDGES}
