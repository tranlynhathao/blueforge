"""Promote a recorded run to the committed evidence/ directory.

Publishing is the only path from runs/ (git-ignored, local) to evidence/
(committed, shown on the website). A run is published only if its integrity
check passes, it was recorded from a clean commit, and a second secret scan
over every file finds nothing.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from . import commit_map
from .context import RunContext
from .evidence import EvidenceError, load_run, verify_run


class PublishError(Exception):
    pass


def publish(ctx: RunContext, runs_dir: Path, run_id: str, label: str, allow_dirty: bool = False) -> Path:
    problems = verify_run(runs_dir, run_id)
    if problems:
        raise PublishError(f"integrity check failed: {problems[:3]}")
    run, results, _ = load_run(runs_dir, run_id)
    if run.get("source", {}).get("dirty") and not allow_dirty:
        raise PublishError("run was recorded from a modified working tree")
    if not run.get("source", {}).get("commit"):
        raise PublishError("run has no source commit")
    src = runs_dir / run_id
    for f in src.rglob("*"):
        if f.is_file():
            hits = ctx.redactor.contains_secret(f.read_text(encoding="utf-8", errors="replace"))
            if hits:
                raise PublishError(f"secret pattern {hits} in {f.relative_to(src)}")
    dest_root = ctx.repo_root / "evidence" / "runs"
    dest = dest_root / run_id
    if dest.exists():
        raise PublishError(f"{run_id} is already published")
    shutil.copytree(src, dest)
    _update_index(ctx.repo_root / "evidence", run, results, label)
    return dest


def _update_index(evidence_dir: Path, run: dict[str, Any], results: dict[str, Any], label: str) -> None:
    index_path = evidence_dir / "index.json"
    index = json.loads(index_path.read_text()) if index_path.is_file() else {"runs": []}
    drill_status = None
    if run.get("kind") == "drill":
        drill_status = results["results"][0]["status"] if results.get("results") else None
    entry = {
        "run_id": run["run_id"],
        "kind": run.get("kind"),
        "scenario": run.get("scenario"),
        "environment": run.get("environment"),
        "environment_kind": run.get("environment_kind"),
        "started_at": run.get("started_at"),
        "commit": run["source"]["commit"],
        "counts": results.get("counts"),
        "status": drill_status,
        "label": label,
    }
    index["runs"] = [r for r in index["runs"] if r["run_id"] != run["run_id"]] + [entry]
    index["runs"].sort(key=lambda r: r["run_id"])
    index_path.write_text(json.dumps(index, indent=2) + "\n")


def verify_published(repo_root: Path) -> list[str]:
    """Integrity of every committed evidence run (used by CI and the site build).

    Also checks that evidence/index.json and the run directories agree in both
    directions. In a fresh checkout this catches run directories that were
    never committed (for example because an ignore rule matched them)."""
    problems = []
    runs = repo_root / "evidence" / "runs"
    index_path = repo_root / "evidence" / "index.json"
    indexed = set()
    entries: dict[str, dict[str, Any]] = {}
    if index_path.is_file():
        entries = {r["run_id"]: r for r in json.loads(index_path.read_text()).get("runs", [])}
        indexed = set(entries)
    present = {d.name for d in runs.iterdir() if d.is_dir()} if runs.is_dir() else set()
    problems += [f"{r}: listed in index.json but the run directory is missing" for r in sorted(indexed - present)]
    problems += [f"{r}: run directory is not listed in index.json" for r in sorted(present - indexed)]
    problems += commit_map.problems(repo_root)
    if not runs.is_dir():
        return problems
    for d in sorted(runs.iterdir()):
        try:
            problems += [f"{d.name}: {p}" for p in verify_run(runs, d.name)]
            run, results, _ = load_run(runs, d.name)
        except EvidenceError as e:
            problems.append(f"{d.name}: {e}")
            continue
        entry = entries.get(d.name)
        if entry:
            # the index is what the site shows: it must match the run's own records
            want_counts = {k: v for k, v in (results.get("counts") or {}).items() if v}
            if {k: v for k, v in (entry.get("counts") or {}).items() if v} != want_counts:
                problems.append(f"{d.name}: index.json counts disagree with results.json")
            if entry.get("commit") != (run.get("source") or {}).get("commit"):
                problems.append(f"{d.name}: index.json commit disagrees with run.json")
            if run.get("kind") == "drill" and results.get("results"):
                if entry.get("status") != results["results"][0].get("status"):
                    problems.append(f"{d.name}: index.json drill status disagrees with results.json")
                if entry.get("scenario") != run.get("scenario"):
                    problems.append(f"{d.name}: index.json drill scenario disagrees with run.json")
        if bad := commit_map.run_commit_problem(repo_root, (run.get("source") or {}).get("commit") or ""):
            problems.append(f"{d.name}: {bad}")
    return problems
