"""Executes controls against an environment and records the run."""

from __future__ import annotations

import hashlib
import traceback
from pathlib import Path

from . import __version__
from .checks import REGISTRY
from .context import REPO_ROOT, RunContext, host_platform, source_revision, tool_versions
from .evidence import EvidenceStore, new_run_id, utcnow
from .model import CheckOutcome, CheckPrerequisiteMissing, ControlResult, Status
from .spec import Control, load_controls


def control_files(root: Path) -> list[Path]:
    """Control files under ``root/controls``; root is the repository, or a profile directory."""
    return sorted((root / "controls").glob("*.yaml"))


def load_all(root: Path) -> list[Control]:
    return load_controls(control_files(root), REGISTRY)


def spec_digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in control_files(root):
        h.update(p.name.encode())
        h.update(p.read_bytes())
    return h.hexdigest()


def execute_control(ctx: RunContext, control: Control, store: EvidenceStore) -> ControlResult:
    started = utcnow()
    check = REGISTRY[control.check_type]
    base = dict(
        control_id=control.id,
        title=control.title,
        family=control.family,
        severity=control.severity,
        started_at=started,
        exception=control.exception,
        references=list(control.references),
    )

    if ctx.kind not in control.environments:
        return ControlResult(
            **base,
            status=Status.NOT_APPLICABLE,
            finished_at=utcnow(),
            summary=f"control applies to {list(control.environments)}, not {ctx.kind}",
        )
    if ctx.kind not in check.env_kinds:
        return ControlResult(
            **base,
            status=Status.NOT_TESTED,
            finished_at=utcnow(),
            summary=f"check type {control.check_type} has no {ctx.kind} implementation",
        )

    n_before = len(ctx.command_log)
    try:
        outcome: CheckOutcome = check.run(ctx, control, store)
    except CheckPrerequisiteMissing as e:
        return ControlResult(**base, status=Status.NOT_TESTED, finished_at=utcnow(), summary=str(e))
    except Exception as e:  # noqa: BLE001 - any check crash is recorded as ERROR, never as PASS
        rel = store.write(
            control.id,
            "error.txt",
            traceback.format_exc() + "\n" + "\n".join(c.to_text() for c in ctx.command_log[n_before:]),
        )
        return ControlResult(
            **base,
            status=Status.ERROR,
            finished_at=utcnow(),
            summary=f"{type(e).__name__}: {e}"[:300],
            evidence=[store.ref(rel)],
        )

    if not outcome.observations:
        status, summary = Status.ERROR, "check produced no observations"
    elif not outcome.evidence:
        status, summary = Status.ERROR, "check produced a conclusion without evidence"
    else:
        status = Status.PASS if outcome.passed else Status.FAIL
        failed = [o.name for o in outcome.observations if not o.ok]
        summary = outcome.summary or (
            f"{len(outcome.observations)} observation(s) passed"
            if not failed
            else f"{len(failed)} of {len(outcome.observations)} failed: " + "; ".join(failed[:5])
        )
    return ControlResult(
        **base,
        status=status,
        finished_at=utcnow(),
        summary=summary,
        observations=[o.to_dict() for o in outcome.observations],
        evidence=[store.ref(e) for e in outcome.evidence],
    )


def run_verify(
    ctx: RunContext, runs_dir: Path, controls: list[Control], only: set[str] | None = None, progress=None
) -> tuple[EvidenceStore, list[ControlResult]]:
    store = EvidenceStore(runs_dir, new_run_id(f"verify-{ctx.env_name}"), ctx.redactor)
    store.create()
    meta = {
        "run_id": store.run_id,
        "kind": "verify",
        "environment": ctx.env_name,
        "environment_kind": ctx.kind,
        "started_at": utcnow(),
        "blueforge_version": __version__,
        "source": source_revision(ctx.repo_root),
        "control_spec_sha256": spec_digest(ctx.spec_root),
        "platform": host_platform(),
        "tools": tool_versions(),
        "selected_controls": sorted(only) if only else "all",
    }
    if ctx.profile_dir:
        # "source" is then the audited project; keep the revision of the tool too.
        meta["profile"] = {"name": ctx.env_name, "compose_project": ctx.env.get("compose_project")}
        meta["blueforge_source"] = source_revision(REPO_ROOT)
    store.write_json("run.json", meta)
    results = []
    for c in controls:
        if only and c.id not in only:
            continue
        if progress:
            progress(f"[{c.id}] {c.title} ...")
        r = execute_control(ctx, c, store)
        if progress:
            progress(f"[{c.id}] {r.status.value}: {r.summary}")
        results.append(r)
    meta["finished_at"] = utcnow()
    store.write_json("run.json", meta)
    counts = {s.value: sum(1 for r in results if r.status == s) for s in Status}
    store.write_json(
        "results.json", {"run_id": store.run_id, "counts": counts, "results": [r.to_dict() for r in results]}
    )
    store.finalize()
    return store, results
