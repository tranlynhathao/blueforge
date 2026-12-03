"""Runs recorded before the history rewrite resolve to the commit with the
same tree, and a map that disagrees with the repository is reported."""

import json
import os
import subprocess

from blueforge import commit_map


def _repo(tmp_path):
    def git(*a):
        return subprocess.run(["git", *a], cwd=tmp_path, capture_output=True, text=True, check=True).stdout.strip()

    git("init", "-q")
    (tmp_path / "f.txt").write_text("x\n")
    git("add", "f.txt")
    tree = git("write-tree")
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "PATH": os.environ["PATH"]}  # fmt: skip
    commit = subprocess.run(
        ["git", "commit-tree", tree, "-m", "c"], cwd=tmp_path, capture_output=True, text=True, check=True, env=env
    ).stdout.strip()
    git("update-ref", "HEAD", commit)
    return git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")


def _write(tmp_path, commits):
    (tmp_path / "evidence").mkdir(exist_ok=True)
    (tmp_path / "evidence/commit-map.json").write_text(json.dumps({"commits": commits}))


def test_rewritten_commit_with_the_same_tree_resolves(tmp_path):
    new, tree = _repo(tmp_path)
    old = "a" * 40
    _write(tmp_path, [{"old": old, "new": new, "tree_old": tree, "tree_new": tree, "tree_equal": True}])
    assert commit_map.resolve(tmp_path, old[:7])[0] == new
    assert commit_map.run_commit_problem(tmp_path, old) is None
    assert commit_map.problems(tmp_path) == []


def test_unknown_or_changed_commits_are_reported(tmp_path):
    new, tree = _repo(tmp_path)
    assert "not in this repository" in commit_map.run_commit_problem(tmp_path, "b" * 40)
    old = "c" * 40
    _write(tmp_path, [{"old": old, "new": new, "tree_old": "d" * 40, "tree_new": tree, "tree_equal": False}])
    assert "different content" in commit_map.run_commit_problem(tmp_path, old)
    _write(tmp_path, [{"old": old, "new": new, "tree_old": tree, "tree_new": "e" * 40, "tree_equal": False}])
    assert any("tree differs" in p for p in commit_map.problems(tmp_path))
