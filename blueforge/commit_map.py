"""Commit provenance across a history rewrite.

Before the repository was first pushed, its history was rewritten once: the
author and committer e-mail became the owner's GitHub no-reply address and a
raw review record was moved out of the repository. Every commit hash changed,
while the published run records keep the hashes they were recorded at, because
evidence is never edited after the fact.

evidence/commit-map.json records, for every rewritten commit, the old hash,
the new hash and both tree hashes. A tree hash covers the full content of the
commit, so equal trees show that a run recorded at the old commit was produced
from exactly the source in the new one. The old objects are kept by the owner
in a local git bundle and are not published.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

MAP_PATH = Path("evidence/commit-map.json")


def _git(root: Path, *args: str) -> str:
    try:
        out = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=10, check=False)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def load(root: Path) -> list[dict[str, Any]]:
    p = root / MAP_PATH
    return json.loads(p.read_text()).get("commits", []) if p.is_file() else []


def entry_for(root: Path, sha: str) -> dict[str, Any] | None:
    hits = [e for e in load(root) if sha and e.get("old", "").startswith(sha)]
    return hits[0] if len(hits) == 1 else None


def resolve(root: Path, sha: str) -> tuple[str, dict[str, Any] | None]:
    """The commit as it exists now (full hash, or '' if unknown) and, for a
    rewritten commit, its map entry."""
    if not sha:
        return "", None
    if (full := _git(root, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}")) and not entry_for(root, sha):
        return full, None
    e = entry_for(root, sha)
    if e and e.get("new") and _git(root, "rev-parse", "--verify", "--quiet", f"{e['new']}^{{commit}}"):
        return e["new"], e
    return "", e


def problems(root: Path) -> list[str]:
    """Each mapped new commit exists and has the recorded tree."""
    out: list[str] = []
    if not (root / ".git").exists():
        return out  # not a checkout (for example a copied evidence directory): cannot check
    for e in load(root):
        old, new = e.get("old", "?"), e.get("new")
        if not new:
            continue  # dropped commit, recorded with a note
        tree = _git(root, "rev-parse", "--verify", "--quiet", f"{new}^{{tree}}")
        if not tree:
            out.append(f"commit-map: {old[:12]} -> {new[:12]}: new commit not in this repository")
        elif tree != e.get("tree_new"):
            out.append(f"commit-map: {old[:12]} -> {new[:12]}: tree differs from the recorded tree")
        if e.get("tree_equal") != (e.get("tree_old") == e.get("tree_new")):
            out.append(f"commit-map: {old[:12]}: tree_equal disagrees with the recorded trees")
    return out


def run_commit_problem(root: Path, sha: str) -> str | None:
    """None if a run's recorded commit is in the repository, or was rewritten
    into a commit with the identical tree."""
    if not (root / ".git").exists():
        return None  # not a checkout (for example an unpacked archive): cannot check
    new, e = resolve(root, sha)
    if e is None:
        return None if new else f"recorded commit {sha[:12]} is not in this repository"
    if not new:
        return f"recorded commit {sha[:12]} maps to a commit that is not in this repository"
    if not e.get("tree_equal"):
        return f"recorded commit {sha[:12]} was rewritten with different content"
    return None
