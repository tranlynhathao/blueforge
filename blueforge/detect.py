"""A small deterministic detection engine for structured JSON events.

Rules live in detections/*.yaml. The same rule definition also carries the
CloudWatch Logs metric-filter pattern used in AWS, so local evaluation and the
cloud alarm are generated from one source.

Rule semantics: events whose fields equal every ``match`` value (a list means
any of its values) are grouped by ``group_by``; an alert fires when a group has
at least ``threshold`` events inside any ``window_seconds`` sliding window. With
``distinct: <field>`` the rule counts the different values of that field in the
window instead of the events, so one object asked for ten times counts once and
ten objects asked for once each count ten. One alert per group per window
start; the alert lists the contributing request IDs.

Field names are looked up as a whole key first (``{"audit.reason": ...}``, the
shape of flat structured logs) and then as a path into nested objects. Values
are compared as text, so ``42`` in a log matches ``"42"`` in a rule.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .spec import SpecError

_RULE_ID = re.compile(r"^DET-[A-Z]{2,6}-\d{3}$")
_FIELD = re.compile(r"^[a-z_][a-z0-9_.]{0,63}$")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    source: str
    match: dict[str, tuple[str, ...] | str]
    group_by: str
    threshold: int
    window_seconds: int
    severity: str
    response: str
    cloudwatch_filter: str | None
    distinct: str | None = None


MAX_WINDOW_SECONDS = 86400


def _values(v: Any) -> tuple[str, ...] | None:
    if isinstance(v, str) and v:
        return (v,)
    if isinstance(v, list) and v and all(isinstance(x, str) and x for x in v):
        return tuple(v)
    return None


def load_rules(directory: Path) -> dict[str, Rule]:
    rules: dict[str, Rule] = {}
    for path in sorted(directory.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text())
        if not isinstance(raw, dict) or raw.get("kind") != "threshold":
            continue
        rid = raw.get("id", "")
        if not _RULE_ID.match(rid):
            raise SpecError(f"{path}: invalid rule id {rid!r}")
        raw_match = raw.get("match") or {}
        match = {k: _values(v) for k, v in raw_match.items()} if isinstance(raw_match, dict) else {}
        if not match or not all(isinstance(k, str) and _FIELD.match(k) and v for k, v in match.items()):
            raise SpecError(f"{path}: match must map field names to a string or a list of strings")
        if not _FIELD.match(str(raw.get("group_by", ""))):
            raise SpecError(f"{path}: invalid group_by")
        distinct = raw.get("distinct")
        if distinct is not None and not (isinstance(distinct, str) and _FIELD.match(distinct)):
            raise SpecError(f"{path}: invalid distinct")
        th, win = raw.get("threshold"), raw.get("window_seconds")
        if not (isinstance(th, int) and th >= 1 and isinstance(win, int) and 1 <= win <= MAX_WINDOW_SECONDS):
            raise SpecError(f"{path}: threshold >= 1 and 1 <= window_seconds <= {MAX_WINDOW_SECONDS} required")
        if rid in rules:
            raise SpecError(f"{path}: duplicate rule id {rid}")
        rules[rid] = Rule(
            rid,
            raw["title"],
            raw["source"],
            {k: v for k, v in match.items() if v},
            raw["group_by"],
            th,
            win,
            raw.get("severity", "medium"),
            raw.get("response", ""),
            (raw.get("cloudwatch") or {}).get("filter_pattern"),
            distinct,
        )
    return rules


def _ts(event: dict[str, Any]) -> dt.datetime | None:
    v = event.get("ts")
    if not isinstance(v, str):
        return None
    try:
        return dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def _get(event: dict[str, Any], dotted: str) -> Any:
    if dotted in event:
        return event[dotted]
    cur: Any = event
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _text(v: Any) -> str | None:
    if v is None or isinstance(v, (dict, list)) or v == "":
        return None
    return str(v)


def evaluate(rule: Rule, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    matched: dict[str, list[tuple[dt.datetime, dict[str, Any]]]] = {}
    wanted = {k: (v,) if isinstance(v, str) else tuple(v) for k, v in rule.match.items()}
    for e in events:
        if all(_text(_get(e, k)) in v for k, v in wanted.items()):
            t = _ts(e)
            key = _text(_get(e, rule.group_by))
            if t is None or key is None:
                continue
            if rule.distinct and _text(_get(e, rule.distinct)) is None:
                continue
            matched.setdefault(key, []).append((t, e))
    alerts = []
    window = dt.timedelta(seconds=rule.window_seconds)
    for key, items in sorted(matched.items()):
        items.sort(key=lambda x: x[0])
        start = 0
        fired_until: dt.datetime | None = None
        for end in range(len(items)):
            while items[end][0] - items[start][0] > window:
                start += 1
            group = items[start : end + 1]
            seen = sorted({str(_get(g[1], rule.distinct)) for g in group}) if rule.distinct else []
            count = len(seen) if rule.distinct else len(group)
            if count >= rule.threshold and (fired_until is None or items[end][0] > fired_until):
                alert = {
                    "rule_id": rule.id,
                    "title": rule.title,
                    "severity": rule.severity,
                    rule.group_by: key,
                    "count": count,
                    "events": len(group),
                    "first_event": group[0][0].isoformat(),
                    "fired_at_event": group[-1][0].isoformat(),
                    "request_ids": [g[1].get("request_id") for g in group],
                    "reasons": sorted({str(g[1].get("reason")) for g in group}),
                }
                seen_values = {k: sorted({str(_get(g[1], k)) for g in group}) for k, v in wanted.items() if len(v) > 1}
                if seen_values:
                    alert["matched"] = seen_values
                if rule.distinct:
                    alert["distinct"] = {"field": rule.distinct, "values": seen[:50]}
                alerts.append(alert)
                fired_until = items[end][0] + window
    return alerts
