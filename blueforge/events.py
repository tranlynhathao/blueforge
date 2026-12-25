"""Event sources of a profile: where detection rules read their events.

A source is the JSON log of one Compose service (or a file of JSON lines in
the same shape), narrowed by ``where`` and given a ``ts`` field::

    event_sources:
      audit:
        service: app
        ts_field: "@timestamp"
        where: {logger_name: payproof.audit}

A rule names its source in ``source:``. Lines that are not JSON objects, do not
match ``where`` or carry no readable timestamp are counted and dropped, never
guessed at.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import docker
from .context import RunContext
from .detect import _get, _text
from .spec import SpecError

_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
_SINCE = re.compile(r"^(\d{1,6}[smh]|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z)$")
MAX_INPUT_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class EventSource:
    name: str
    service: str
    ts_field: str
    where: dict[str, str]


@dataclass
class Read:
    events: list[dict[str, Any]]
    lines: int
    dropped: int


def load_sources(env: dict[str, Any]) -> dict[str, EventSource]:
    raw = env.get("event_sources") or {}
    if not isinstance(raw, dict):
        raise SpecError("event_sources must be a mapping of source name to its settings")
    out = {}
    for name, cfg in raw.items():
        where = cfg.get("where") or {} if isinstance(cfg, dict) else None
        if not isinstance(name, str) or not _NAME.match(name) or not isinstance(cfg, dict):
            raise SpecError(f"event_sources: invalid source {name!r}")
        if not isinstance(cfg.get("service"), str) or not _SERVICE.match(cfg["service"]):
            raise SpecError(f"event_sources.{name}: 'service' must name a Compose service")
        if not isinstance(where, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in where.items()):
            raise SpecError(f"event_sources.{name}: 'where' must map field names to strings")
        ts_field = cfg.get("ts_field", "ts")
        if not isinstance(ts_field, str) or not ts_field:
            raise SpecError(f"event_sources.{name}: invalid ts_field")
        out[name] = EventSource(name, cfg["service"], ts_field, dict(where))
    return out


def normalize(source: EventSource, objects: list[dict[str, Any]]) -> Read:
    """Keep the objects of this source and give each a UTC ``ts``."""
    events = []
    for obj in objects:
        if any(_text(_get(obj, k)) != v for k, v in source.where.items()):
            continue
        raw = _get(obj, source.ts_field)
        try:
            t = dt.datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        except ValueError:
            continue
        if t.tzinfo is None:
            continue
        event = dict(obj)
        event["ts"] = t.astimezone(dt.UTC).isoformat().replace("+00:00", "Z")
        events.append(event)
    return Read(events, len(objects), len(objects) - len(events))


def read_service(ctx: RunContext, source: EventSource, since: str | None) -> Read:
    if since is not None and not _SINCE.match(since):
        raise SpecError(f"since must be a duration such as 15m or an RFC 3339 UTC time, not {since!r}")
    return normalize(source, docker.json_lines(docker.logs(ctx, source.service, since=since)))


def read_file(path: Path, source: EventSource) -> Read:
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise SpecError(f"{path} is larger than {MAX_INPUT_BYTES} bytes; split it")
    return normalize(source, docker.json_lines(path.read_text(encoding="utf-8", errors="replace")))
