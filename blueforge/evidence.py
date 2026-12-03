"""Run directories, evidence files and integrity verification.

Layout of one run::

    runs/<run_id>/
      run.json            metadata: environment, revision, tool versions, times
      results.json        one ControlResult per control (written at the end)
      manifest.json       sha256 of every evidence file
      evidence/<control_id>/<name>
      report.html

Every evidence file is redacted before it is written and hashed after. A
report is only valid when every referenced file exists and its hash matches.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

from .redact import Redactor

_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
RUN_ID_PATTERN = re.compile(r"^\d{8}T\d{6}Z-[a-z0-9-]{1,32}-[0-9a-f]{6}$")


def utcnow() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_run_id(kind: str) -> str:
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{kind}-{secrets.token_hex(3)}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class EvidenceError(Exception):
    pass


class EvidenceStore:
    def __init__(self, runs_dir: Path, run_id: str, redactor: Redactor) -> None:
        if not RUN_ID_PATTERN.match(run_id):
            raise EvidenceError(f"invalid run id: {run_id!r}")
        self.run_id = run_id
        self.root = runs_dir / run_id
        self.redactor = redactor
        self._hashes: dict[str, str] = {}

    def create(self) -> None:
        (self.root / "evidence").mkdir(parents=True, exist_ok=False)

    def write(self, control_id: str, name: str, content: str | bytes | Any) -> str:
        """Redact, write and hash one evidence item. Returns the relative path."""
        if not _SAFE_NAME.match(control_id) or not _SAFE_NAME.match(name):
            raise EvidenceError(f"unsafe evidence path component: {control_id!r}/{name!r}")
        if isinstance(content, bytes):
            text = content.decode("utf-8", errors="replace")
        elif isinstance(content, str):
            text = content
        else:
            text = json.dumps(content, indent=2, sort_keys=True, default=str)
        text = self.redactor.redact(text)
        rel = f"evidence/{control_id}/{name}"
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self._hashes[rel] = sha256_file(path)
        return rel

    def write_json(self, name: str, data: Any) -> None:
        text = json.dumps(data, indent=2, sort_keys=True, default=str)
        (self.root / name).write_text(self.redactor.redact(text) + "\n", encoding="utf-8")

    def ref(self, rel: str) -> dict[str, str]:
        return {"path": rel, "sha256": self._hashes[rel]}

    def finalize(self) -> None:
        self.write_json("manifest.json", {"run_id": self.run_id, "files": dict(sorted(self._hashes.items()))})


def load_run(runs_dir: Path, run_id: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    if not RUN_ID_PATTERN.match(run_id):
        raise EvidenceError(f"invalid run id: {run_id!r}")
    root = runs_dir / run_id
    try:
        run = json.loads((root / "run.json").read_text())
        results = json.loads((root / "results.json").read_text())
        manifest = json.loads((root / "manifest.json").read_text())
    except FileNotFoundError as e:
        raise EvidenceError(f"run {run_id} is incomplete: {e.filename} missing") from e
    return run, results, manifest


def verify_run(runs_dir: Path, run_id: str) -> list[str]:
    """Return integrity problems; an empty list means every reference resolves.

    Checks: each result's evidence exists, lies inside the run directory,
    matches both the hash recorded in the result and in the manifest; PASS and
    FAIL conclusions carry at least one evidence file; no unlisted files exist;
    every file the manifest lists exists with its hash (also files no result
    references, such as drill records); each verdict agrees with its own
    observations (PASS exactly when there are observations and all are ok).

    What this proves: the published files agree with each other. It does not
    prove who produced them or that nobody with write access regenerated a
    consistent set; that rests on the git history (and would need signing).
    """
    run, results, manifest = load_run(runs_dir, run_id)
    root = (runs_dir / run_id).resolve()
    problems: list[str] = []
    listed = manifest.get("files", {})
    referenced: set[str] = set()
    for r in results.get("results", []):
        cid = r.get("control_id", "?")
        if r.get("status") in ("PASS", "FAIL") and not r.get("evidence"):
            problems.append(f"{cid}: {r['status']} without evidence")
        oks = [o.get("ok") for o in r.get("observations", [])]
        if r.get("status") == "PASS" and not (oks and all(oks)):
            problems.append(f"{cid}: PASS but not every observation passed")
        if r.get("status") == "FAIL" and (not oks or all(oks)):
            problems.append(f"{cid}: FAIL without a failed observation")
        for ev in r.get("evidence", []):
            rel = ev.get("path", "")
            referenced.add(rel)
            path = (root / rel).resolve()
            if root not in path.parents:
                problems.append(f"{cid}: evidence path escapes run directory: {rel}")
                continue
            if not path.is_file():
                problems.append(f"{cid}: missing evidence {rel}")
                continue
            actual = sha256_file(path)
            if actual != ev.get("sha256"):
                problems.append(f"{cid}: hash mismatch for {rel}")
            if listed.get(rel) != actual:
                problems.append(f"{cid}: manifest hash mismatch for {rel}")
    for rel, digest in listed.items():
        path = (root / rel).resolve()
        if root not in path.parents or not path.is_file():
            problems.append(f"manifest lists a missing file: {rel}")
        elif sha256_file(path) != digest:
            problems.append(f"manifest hash mismatch for {rel}")
    counts: dict[str, int] = {}
    for r in results.get("results", []):
        counts[r.get("status", "?")] = counts.get(r.get("status", "?"), 0) + 1
    if {k: v for k, v in (results.get("counts") or {}).items() if v} != counts:
        problems.append("results.json counts disagree with its results")
    for dirpath, _, files in os.walk(root / "evidence"):
        for f in files:
            rel = str((Path(dirpath) / f).relative_to(root))
            if rel not in listed:
                problems.append(f"unlisted evidence file: {rel}")
    if run.get("run_id") != run_id:
        problems.append("run.json run_id does not match directory")
    # drill.json is what the site shows for a drill; it is not in the
    # manifest, so it must agree with the run's own result and scenario.
    drill_path = runs_dir / run_id / "drill.json"
    if run.get("kind") == "drill":
        if not drill_path.is_file():
            problems.append("drill run without drill.json")
        else:
            try:
                drill = json.loads(drill_path.read_text())
            except ValueError:
                drill = None
            if not isinstance(drill, dict):
                problems.append("drill.json is not a JSON object")
                drill = {}
            first = (results.get("results") or [{}])[0]
            scenario = str(run.get("scenario") or "")
            if drill.get("status") != first.get("status"):
                problems.append("drill.json status disagrees with results.json")
            if drill.get("summary") != first.get("summary"):
                problems.append("drill.json summary disagrees with results.json")
            if drill.get("scenario") != scenario or first.get("control_id") != f"DRILL-{scenario.upper()}":
                problems.append("drill.json scenario disagrees with run.json and results.json")
    elif drill_path.exists():
        problems.append("drill.json in a run that is not a drill")
    return problems
