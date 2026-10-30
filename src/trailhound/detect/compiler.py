"""Compile Sigma-style `detection` blocks into DuckDB SQL over the `events` table.

Native TrailHound rules and imported Sigma rules share this compiler, so both use the
same field names (CloudTrail's own, e.g. `eventName`, `userIdentity.type`,
`requestParameters.userName`) and the same matching semantics:

  * string matches are case-insensitive unless `|cased` is given;
  * `*` and `?` in a value are wildcards (escape them with a backslash);
  * a list of values is OR, `|all` turns it into AND;
  * a map is AND of its fields; a list of maps is OR of the maps;
  * a list of bare strings is a keyword search over the whole raw record.

Supported modifiers: contains, startswith, endswith, all, re, cidr, exists, cased,
fieldref, lt, lte, gt, gte. Anything else raises UnsupportedFeature.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

# CloudTrail field -> column in `events`. Everything else is read from the raw JSON.
COLUMNS: dict[str, str] = {
    "eventID": "event_id",
    "eventTime": "CAST(event_time AS VARCHAR)",
    "eventVersion": "event_version",
    "eventSource": "event_source",
    "eventName": "event_name",
    "awsRegion": "aws_region",
    "sourceIPAddress": "source_ip",
    "userAgent": "user_agent",
    "errorCode": "error_code",
    "errorMessage": "error_message",
    "eventType": "event_type",
    "eventCategory": "event_category",
    "readOnly": "read_only",
    "recipientAccountId": "recipient_account_id",
    "vpcEndpointId": "vpc_endpoint_id",
    "sessionCredentialFromConsole": "console_session",
    "userIdentity.type": "ui_type",
    "userIdentity.principalId": "ui_principal_id",
    "userIdentity.arn": "ui_arn",
    "userIdentity.accountId": "ui_account_id",
    "userIdentity.accessKeyId": "access_key_id",
    "userIdentity.userName": "ui_user_name",
    "userIdentity.invokedBy": "invoked_by",
    "userIdentity.identityProvider": "identity_provider",
    "userIdentity.sessionContext.sessionIssuer.type": "issuer_type",
    "userIdentity.sessionContext.sessionIssuer.arn": "issuer_arn",
    "userIdentity.sessionContext.sessionIssuer.userName": "issuer_name",
    "userIdentity.sessionContext.attributes.mfaAuthenticated": "mfa_authenticated",
    "userIdentity.sessionContext.attributes.creationDate": "session_created",
    "userIdentity.sessionContext.sourceIdentity": "source_identity",
    "userIdentity.sessionContext.ec2RoleDelivery": "ec2_role_delivery",
    # TrailHound derived fields
    "actor": "actor",
    "principal": "principal",
    "principalName": "principal_name",
    "uaFamily": "ua_family",
    "success": "CAST(success AS VARCHAR)",
    "isAwsSource": "CAST(is_aws_source AS VARCHAR)",
}
JSON_COLUMNS = {
    "requestParameters": "request_parameters",
    "responseElements": "response_elements",
    "additionalEventData": "additional_event_data",
    "resources": "resources",
}
SUPPORTED_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "all",
    "re",
    "cidr",
    "exists",
    "cased",
    "fieldref",
    "lt",
    "lte",
    "gt",
    "gte",
}


class UnsupportedFeature(ValueError):
    """The rule uses something this compiler does not translate."""


def quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def json_path(parts: list[str]) -> str:
    segs = []
    for p in parts:
        if not p:
            raise UnsupportedFeature("empty path segment in field name")
        segs.append('"' + p.replace('"', '\\"') + '"')
    return "$." + ".".join(segs)


def field_sql(name: str) -> str:
    """SQL expression (VARCHAR) for a CloudTrail field name."""
    if name in COLUMNS:
        return COLUMNS[name]
    head, _, rest = name.partition(".")
    if head in JSON_COLUMNS:
        if not rest:
            return f"CAST({JSON_COLUMNS[head]} AS VARCHAR)"
        return f"json_extract_string({JSON_COLUMNS[head]}, {quote(json_path(rest.split('.')))})"
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", name):
        raise UnsupportedFeature(f"field name {name!r} is not a plain CloudTrail path")
    return f"json_extract_string(raw, {quote(json_path(name.split('.')))})"


def _like_pattern(value: str, prefix: bool, suffix: bool) -> tuple[str, bool]:
    """Sigma value -> LIKE pattern. Returns (pattern, has_wildcard)."""
    out: list[str] = []
    wildcard = False
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            lit = value[i + 1]
            out.append("\\\\" if lit == "\\" else lit)
            i += 2
            continue
        if ch == "*":
            out.append("%")
            wildcard = True
        elif ch == "?":
            out.append("_")
            wildcard = True
        elif ch in "%_\\":
            out.append("\\" + ch)
        else:
            out.append(ch)
        i += 1
    pat = "".join(out)
    if prefix:
        pat = "%" + pat
    if suffix:
        pat = pat + "%"
    return pat, wildcard or prefix or suffix


def _value_sql(expr: str, value: Any, mods: list[str]) -> str:
    cased = "cased" in mods
    if value is None:
        return f"{expr} IS NULL"
    if isinstance(value, bool):
        value = "true" if value else "false"
    if "exists" in mods:
        want = value in (True, "true", "True", "yes")
        return f"{expr} IS NOT NULL" if want else f"{expr} IS NULL"
    if "fieldref" in mods:
        other = field_sql(str(value))
        return f"{expr} IS NOT DISTINCT FROM {other}" if cased else f"lower({expr}) IS NOT DISTINCT FROM lower({other})"
    for op, sym in (("lt", "<"), ("lte", "<="), ("gt", ">"), ("gte", ">=")):
        if op in mods:
            if not isinstance(value, int | float):
                raise UnsupportedFeature(f"|{op} needs a number, got {value!r}")
            return f"try_cast({expr} AS DOUBLE) {sym} {float(value)}"
    if "re" in mods:
        flags = "" if cased else "i"
        return f"regexp_matches({expr}, {quote(str(value))}, '{flags}s')"
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)
        if net.version != 4:
            return f"{expr} LIKE {quote(str(net.network_address).rstrip(':') + '%')}"
        lo, hi = int(net.network_address), int(net.broadcast_address)
        return f"th_ip4({expr}) BETWEEN {lo} AND {hi}"
    text = str(value)
    pat, wild = _like_pattern(
        text, "contains" in mods or "endswith" in mods, "contains" in mods or "startswith" in mods
    )
    if wild:
        op = "LIKE" if cased else "ILIKE"
        return f"{expr} {op} {quote(pat)} ESCAPE '\\'"
    plain = text.replace("\\*", "*").replace("\\?", "?")
    if cased:
        return f"{expr} = {quote(plain)}"
    return f"lower({expr}) = {quote(plain.lower())}"


def field_condition(key: str, value: Any) -> str:
    name, *mods = key.split("|")
    unknown = [m for m in mods if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise UnsupportedFeature(f"modifier(s) not supported: {', '.join(unknown)}")
    expr = field_sql(name)
    values = value if isinstance(value, list) else [value]
    if not values:
        raise UnsupportedFeature(f"empty value list for {key}")
    parts = [_value_sql(expr, v, mods) for v in values]
    joiner = " AND " if "all" in mods else " OR "
    return parts[0] if len(parts) == 1 else "(" + joiner.join(parts) + ")"


def keyword_condition(values: list[Any]) -> str:
    parts = []
    for v in values:
        pat, _ = _like_pattern(str(v), True, True)
        parts.append(f"CAST(raw AS VARCHAR) ILIKE {quote(pat)} ESCAPE '\\'")
    return "(" + " OR ".join(parts) + ")"


def search_identifier(definition: Any) -> str:
    if isinstance(definition, dict):
        if not definition:
            raise UnsupportedFeature("empty selection")
        conds = [field_condition(str(k), v) for k, v in definition.items()]
        return conds[0] if len(conds) == 1 else "(" + " AND ".join(conds) + ")"
    if isinstance(definition, list):
        if all(isinstance(x, dict) for x in definition):
            return "(" + " OR ".join(search_identifier(x) for x in definition) + ")"
        if all(not isinstance(x, dict | list) for x in definition):
            return keyword_condition(definition)
        raise UnsupportedFeature("mixed list of maps and keywords")
    if isinstance(definition, str | int):
        return keyword_condition([definition])
    raise UnsupportedFeature(f"unsupported detection item of type {type(definition).__name__}")


_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def _tokens(condition: str) -> list[str]:
    if "|" in condition:
        raise UnsupportedFeature(
            "aggregation in condition (`| count() ...`) is not supported; use a native rule with an `aggregate` block"
        )
    return [m.group(1) for m in _TOKEN.finditer(condition) if m.group(1)]


class _Parser:
    def __init__(self, tokens: list[str], idents: dict[str, str]) -> None:
        self.t = tokens
        self.i = 0
        self.idents = idents

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise UnsupportedFeature("condition ended unexpectedly")
        self.i += 1
        return tok

    def parse(self) -> str:
        out = self.or_expr()
        if self.peek() is not None:
            raise UnsupportedFeature(f"unexpected token {self.peek()!r} in condition")
        return out

    def or_expr(self) -> str:
        parts = [self.and_expr()]
        while (self.peek() or "").lower() == "or":
            self.take()
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"

    def and_expr(self) -> str:
        parts = [self.not_expr()]
        while (self.peek() or "").lower() == "and":
            self.take()
            parts.append(self.not_expr())
        return parts[0] if len(parts) == 1 else "(" + " AND ".join(parts) + ")"

    def not_expr(self) -> str:
        if (self.peek() or "").lower() == "not":
            self.take()
            return f"(NOT coalesce({self.not_expr()}, false))"
        return self.atom()

    def atom(self) -> str:
        tok = self.take()
        low = tok.lower()
        if tok == "(":
            inner = self.or_expr()
            if self.take() != ")":
                raise UnsupportedFeature("unbalanced parentheses in condition")
            return inner
        if low in {"1", "any", "all"} and (self.peek() or "").lower() == "of":
            self.take()
            target = self.take()
            names = self._match(target)
            joiner = " AND " if low == "all" else " OR "
            return "(" + joiner.join(self.idents[n] for n in names) + ")"
        if tok in self.idents:
            return self.idents[tok]
        raise UnsupportedFeature(f"unknown identifier {tok!r} in condition")

    def _match(self, target: str) -> list[str]:
        if target.lower() == "them":
            names = [n for n in self.idents if not n.startswith("_")]
        else:
            rx = re.compile("^" + re.escape(target).replace("\\*", ".*") + "$")
            names = [n for n in self.idents if rx.match(n)]
        if not names:
            raise UnsupportedFeature(f"`of {target}` matches no search identifier")
        return names


def compile_detection(detection: dict[str, Any]) -> str:
    """Compile a whole `detection` block to a WHERE clause."""
    if not isinstance(detection, dict) or "condition" not in detection:
        raise UnsupportedFeature("detection block needs a `condition`")
    cond = detection["condition"]
    if isinstance(cond, list):
        if len(cond) != 1:
            raise UnsupportedFeature("multiple conditions in one rule")
        cond = cond[0]
    if "timeframe" in detection:
        raise UnsupportedFeature("`timeframe` is not supported")
    idents = {k: search_identifier(v) for k, v in detection.items() if k not in {"condition", "timeframe"}}
    return _Parser(_tokens(str(cond)), idents).parse()
