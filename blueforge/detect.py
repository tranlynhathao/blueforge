"""A small deterministic detection engine for structured JSON events.

Rules live in detections/*.yaml. The same rule definition also carries the
CloudWatch Logs metric-filter pattern used in AWS, so local evaluation and the
cloud alarm are generated from one source.

Rule semantics: events whose fields equal every ``match`` value are grouped by
``group_by``; an alert fires when a group has at least ``threshold`` events
inside any ``window_seconds`` sliding window. One alert per group per window
start; the alert lists the contributing request IDs.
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
    match: dict[str, str]
    group_by: str
    threshold: int
    window_seconds: int
    severity: str
    response: str
    cloudwatch_filter: str | None


def load_rules(directory: Path) -> dict[str, Rule]:
    rules: dict[str, Rule] = {}
    for path in sorted(directory.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text())
        if not isinstance(raw, dict) or raw.get("kind") != "threshold":
            continue
        rid = raw.get("id", "")
        if not _RULE_ID.match(rid):
            raise SpecError(f"{path}: invalid rule id {rid!r}")
        match = raw.get("match") or {}
        if not match or not all(_FIELD.match(k) and isinstance(v, str) for k, v in match.items()):
            raise SpecError(f"{path}: match must map field names to strings")
        if not _FIELD.match(str(raw.get("group_by", ""))):
            raise SpecError(f"{path}: invalid group_by")
        th, win = raw.get("threshold"), raw.get("window_seconds")
        if not (isinstance(th, int) and th >= 1 and isinstance(win, int) and 1 <= win <= 3600):
            raise SpecError(f"{path}: threshold >= 1 and 1 <= window_seconds <= 3600 required")
        rules[rid] = Rule(
            rid,
            raw["title"],
            raw["source"],
            match,
            raw["group_by"],
            th,
            win,
            raw.get("severity", "medium"),
            raw.get("response", ""),
            (raw.get("cloudwatch") or {}).get("filter_pattern"),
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
    cur: Any = event
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def evaluate(rule: Rule, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    matched: dict[str, list[tuple[dt.datetime, dict[str, Any]]]] = {}
    for e in events:
        if all(_get(e, k) == v for k, v in rule.match.items()):
            t = _ts(e)
            key = _get(e, rule.group_by)
            if t is None or key in (None, ""):
                continue
            matched.setdefault(str(key), []).append((t, e))
    alerts = []
    window = dt.timedelta(seconds=rule.window_seconds)
    for key, items in sorted(matched.items()):
        items.sort(key=lambda x: x[0])
        start = 0
        fired_until: dt.datetime | None = None
        for end in range(len(items)):
            while items[end][0] - items[start][0] > window:
                start += 1
            count = end - start + 1
            if count >= rule.threshold and (fired_until is None or items[end][0] > fired_until):
                group = items[start : end + 1]
                alerts.append(
                    {
                        "rule_id": rule.id,
                        "title": rule.title,
                        "severity": rule.severity,
                        rule.group_by: key,
                        "count": count,
                        "first_event": group[0][0].isoformat(),
                        "fired_at_event": group[-1][0].isoformat(),
                        "request_ids": [g[1].get("request_id") for g in group],
                        "reasons": sorted({str(g[1].get("reason")) for g in group}),
                    }
                )
                fired_until = items[end][0] + window
    return alerts
