"""Detection rules of a profile, measured against traffic.

Three things are done here, all with the same rules and event sources:

* ``scan``: evaluate the rules on what a service logged recently, or on a file.
* ``replay_recordings``: replay recorded events. Every rule has files under
  ``detections/tests/<RULE>/``: each ``fires*.jsonl`` must raise the rule and
  each ``silent*.jsonl`` must not. No Docker is needed, so this runs in CI.
* ``run_exercises``: run a traffic command against the running project (an
  attack pattern, or ordinary use), read the events the project logged for it,
  and compare which rules fired with what ``exercises.yaml`` expects. A rule
  that is not expected to fire must stay silent, so ordinary traffic is an
  exercise with an empty ``expect_fire``.

An exercise sends attack-shaped traffic, so it runs only against a loopback
address. The command is an argv list started in the profile directory: a
profile is code, read it before running one that someone else wrote.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .context import REPO_ROOT, RunContext, host_platform, source_revision, tool_versions
from .detect import Rule, evaluate, load_rules
from .events import EventSource, Read, load_sources, normalize, read_file, read_service
from .evidence import EvidenceStore, new_run_id, utcnow
from .model import ControlResult, Status
from .spec import SpecError

_EXERCISE_ID = re.compile(r"^EX-[A-Z]{2,8}-\d{3}$")
_FIXTURE = re.compile(r"^(fires|silent)[a-z0-9_-]*\.jsonl$")
MAX_TIMEOUT = 900
SETTLE_SECONDS = 2.0


@dataclass(frozen=True)
class Exercise:
    id: str
    title: str
    technique: str
    command: tuple[str, ...]
    timeout_seconds: int
    expect_fire: tuple[str, ...]
    note: str = ""


@dataclass
class Scan:
    reads: dict[str, Read] = field(default_factory=dict)
    alerts: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "sources": {
                n: {"lines": r.lines, "events": len(r.events), "dropped": r.dropped} for n, r in self.reads.items()
            },
            "alerts": self.alerts,
        }


def rules_of(spec_root: Path) -> dict[str, Rule]:
    directory = spec_root / "detections"
    return load_rules(directory) if directory.is_dir() else {}


def _source(sources: dict[str, EventSource], rule: Rule) -> EventSource:
    """A rule whose source the environment does not describe reads events that
    already carry ``ts`` (BlueForge's own lab logs)."""
    return sources.get(rule.source) or EventSource(rule.source, rule.source, "ts", {})


def scan(ctx: RunContext, rules: dict[str, Rule], since: str | None, input_file: Path | None = None) -> Scan:
    sources = load_sources(ctx.env)
    out = Scan()
    for rule in rules.values():
        src = _source(sources, rule)
        if src.name not in out.reads:
            out.reads[src.name] = read_file(input_file, src) if input_file else read_service(ctx, src, since)
        out.alerts.extend(evaluate(rule, out.reads[src.name].events))
    return out


def replay_recordings(spec_root: Path, env: dict[str, Any]) -> list[dict[str, Any]]:
    sources = load_sources(env)
    results = []
    for rule in rules_of(spec_root).values():
        directory = spec_root / "detections" / "tests" / rule.id
        files = sorted(p for p in directory.glob("*.jsonl") if _FIXTURE.match(p.name)) if directory.is_dir() else []
        cases = []
        for path in files:
            want = path.name.startswith("fires")
            read = read_file(path, _source(sources, rule))
            alerts = evaluate(rule, read.events)
            cases.append(
                {
                    "file": path.name,
                    "expected": "alert" if want else "no alert",
                    "events": len(read.events),
                    "alerts": len(alerts),
                    "ok": bool(alerts) == want and len(read.events) > 0,
                }
            )
        has_fire = any(c["file"].startswith("fires") for c in cases)
        has_silent = any(c["file"].startswith("silent") for c in cases)
        status = "UNTESTED" if not (has_fire and has_silent) else "PASS" if all(c["ok"] for c in cases) else "FAIL"
        results.append({"rule": rule.id, "title": rule.title, "status": status, "cases": cases})
    return results


def load_exercises(profile_dir: Path, rules: dict[str, Rule]) -> list[Exercise]:
    path = profile_dir / "exercises.yaml"
    if not path.is_file():
        raise SpecError(f"{path} not found: a profile lists its exercises there")
    raw = yaml.safe_load(path.read_text())
    items = raw.get("exercises") if isinstance(raw, dict) else None
    if not isinstance(items, list) or not items:
        raise SpecError(f"{path}: 'exercises' must be a non-empty list")
    out: list[Exercise] = []
    for item in items:
        eid = item.get("id") if isinstance(item, dict) else None
        if not isinstance(eid, str) or not _EXERCISE_ID.match(eid) or any(e.id == eid for e in out):
            raise SpecError(f"{path}: invalid or repeated exercise id {eid!r}")
        command = item.get("command")
        if not (isinstance(command, list) and command and all(isinstance(a, str) and a for a in command)):
            raise SpecError(f"{path}: {eid}: 'command' must be a list of strings (argv, no shell)")
        timeout = item.get("timeout_seconds", 120)
        if not (isinstance(timeout, int) and 1 <= timeout <= MAX_TIMEOUT):
            raise SpecError(f"{path}: {eid}: timeout_seconds must be 1..{MAX_TIMEOUT}")
        fire = item.get("expect_fire") or []
        if not (isinstance(fire, list) and all(isinstance(r, str) for r in fire)):
            raise SpecError(f"{path}: {eid}: expect_fire must be a list of rule ids")
        unknown = sorted(set(fire) - set(rules))
        if unknown:
            raise SpecError(f"{path}: {eid}: expect_fire names unknown rule(s) {unknown}")
        if not isinstance(item.get("title"), str) or not item["title"]:
            raise SpecError(f"{path}: {eid}: 'title' is required")
        out.append(
            Exercise(
                eid,
                item["title"],
                str(item.get("technique", "")),
                tuple(command),
                timeout,
                tuple(fire),
                str(item.get("note", "")),
            )
        )
    return out


def target_url(ctx: RunContext) -> str:
    """Base URL of the project's listener; refuses anything but loopback."""
    edge = ctx.env.get("edge") or {}
    scheme = edge.get("scheme", "https")
    port = edge.get("http_port") if scheme == "http" else edge.get("https_port")
    address = str(edge.get("connect_address", ""))
    try:
        loopback = ipaddress.ip_address(address).is_loopback
    except ValueError:
        loopback = False
    if not loopback or not isinstance(port, int):
        raise SpecError(
            f"exercises send attack-shaped traffic and run only against a loopback address; "
            f"edge.connect_address is {address!r}"
        )
    host = f"[{address}]" if ":" in address else address
    return f"{scheme}://{host}:{port}"


def _seconds(alert: dict[str, Any]) -> float:
    first = dt.datetime.fromisoformat(alert["first_event"])
    fired = dt.datetime.fromisoformat(alert["fired_at_event"])
    return round((fired - first).total_seconds(), 3)


def _run_one(ctx: RunContext, ex: Exercise, rules: dict[str, Rule], store: EvidenceStore, url: str) -> ControlResult:
    assert ctx.profile_dir is not None
    started = utcnow()
    since = (dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    observations: list[dict[str, Any]] = []

    def observe(name: str, ok: bool, expected: Any, observed: Any, note: str = "") -> None:
        observations.append({"name": name, "ok": ok, "expected": expected, "observed": observed, "note": note})

    env = {"BLUEFORGE_TARGET": url, "BLUEFORGE_PROJECT_ROOT": str(ctx.repo_root)}
    res = ctx.run(list(ex.command), timeout=ex.timeout_seconds, env=env, cwd=str(ctx.profile_dir))
    observe("traffic command exits 0", res.returncode == 0, 0, res.returncode)
    time.sleep(SETTLE_SECONDS)
    found = scan(ctx, rules, since)
    by_rule: dict[str, list[dict[str, Any]]] = {rid: [] for rid in rules}
    for alert in found.alerts:
        by_rule[alert["rule_id"]].append(alert)
    for rid in sorted(rules):
        alerts = by_rule[rid]
        if rid in ex.expect_fire:
            note = ""
            if alerts:
                note = f"condition met after {alerts[0]['events']} matching event(s), {_seconds(alerts[0])} s"
            observe(f"{rid} fires", bool(alerts), "alert", f"{len(alerts)} alert(s)", note)
        else:
            observe(f"{rid} stays silent", not alerts, "no alert", f"{len(alerts)} alert(s)")
    events = [e for read in found.reads.values() for e in read.events]
    evidence = [
        store.write(ex.id, "command.txt", res.to_text()),
        store.write(ex.id, "events.jsonl", "\n".join(json.dumps(e, sort_keys=True) for e in events)),
        store.write(ex.id, "alerts.json", {"since": since, **found.summary()}),
    ]
    ok = all(o["ok"] for o in observations)
    fired = sorted(rid for rid, a in by_rule.items() if a)
    return ControlResult(
        control_id=ex.id,
        title=ex.title,
        family="detection",
        severity="medium",
        status=Status.PASS if ok else Status.FAIL,
        summary=f"{len(events)} event(s) read; fired: {fired or 'none'}; expected: {sorted(ex.expect_fire) or 'none'}",
        started_at=started,
        finished_at=utcnow(),
        observations=observations,
        evidence=[store.ref(rel) for rel in evidence],
        references=[ex.technique] if ex.technique else [],
    )


def run_exercises(
    ctx: RunContext, runs_dir: Path, only: set[str] | None = None, progress=None
) -> tuple[EvidenceStore, list[ControlResult]]:
    if ctx.profile_dir is None:
        raise SpecError("exercises belong to a profile: pass --profile DIR")
    rules = rules_of(ctx.spec_root)
    if not rules:
        raise SpecError(f"{ctx.spec_root}/detections has no rules")
    exercises = load_exercises(ctx.profile_dir, rules)
    if only and not only <= {e.id for e in exercises}:
        raise SpecError(f"unknown exercise id(s): {sorted(only - {e.id for e in exercises})}")
    url = target_url(ctx)
    store = EvidenceStore(runs_dir, new_run_id(f"exercise-{ctx.env_name}"), ctx.redactor)
    store.create()
    meta = {
        "run_id": store.run_id,
        "kind": "exercise",
        "environment": ctx.env_name,
        "environment_kind": ctx.kind,
        "started_at": utcnow(),
        "blueforge_version": __version__,
        "source": source_revision(ctx.repo_root),
        "blueforge_source": source_revision(REPO_ROOT),
        "profile": {"name": ctx.env_name, "compose_project": ctx.env.get("compose_project")},
        "rules": {r.id: {"threshold": r.threshold, "window_seconds": r.window_seconds} for r in rules.values()},
        "platform": host_platform(),
        "tools": tool_versions(),
        "selected_controls": sorted(only) if only else "all",
    }
    store.write_json("run.json", meta)
    results = []
    for ex in exercises:
        if only and ex.id not in only:
            continue
        if progress:
            progress(f"[{ex.id}] {ex.title} ...")
        result = _run_one(ctx, ex, rules, store, url)
        if progress:
            progress(f"[{ex.id}] {result.status.value}: {result.summary}")
        results.append(result)
    meta["finished_at"] = utcnow()
    store.write_json("run.json", meta)
    counts = {s.value: sum(1 for r in results if r.status == s) for s in Status}
    store.write_json(
        "results.json", {"run_id": store.run_id, "counts": counts, "results": [r.to_dict() for r in results]}
    )
    store.finalize()
    return store, results


__all__ = ["Exercise", "Scan", "load_exercises", "normalize", "run_exercises", "rules_of", "scan", "replay_recordings"]
