"""Integration tests against real containers.

Run with: uv run pytest -m integration
They require Docker and the local secrets (scripts/gen-local-secrets.sh).
The secure stack must already be up (make up); the insecure fixture is
started and removed by the test itself.
"""

import json
import subprocess
from pathlib import Path

import pytest

from blueforge.context import load_environment
from blueforge.evidence import verify_run
from blueforge.model import Status
from blueforge.runner import load_all, run_verify

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.integration

STRUCTURAL = {"NET-001", "NET-002", "CTR-001", "DRF-001", "SVC-002"}


def compose(project: str, *args: str, files=("compose.yaml",)) -> subprocess.CompletedProcess:
    argv = ["docker", "compose", "-p", project]
    for f in files:
        argv += ["-f", f]
    return subprocess.run([*argv, *args], cwd=REPO, capture_output=True, text=True, timeout=600)


def verify(env: str, tmp_path: Path, only: set[str]):
    ctx = load_environment(env, REPO)
    store, results = run_verify(ctx, tmp_path, load_all(REPO), only)
    assert verify_run(tmp_path, store.run_id) == []
    return {r.control_id: r for r in results}


@pytest.fixture(scope="module")
def insecure_stack():
    files = ("compose.yaml", "tests/fixtures/compose.insecure.yaml")
    up = compose("blueforge-insecure", "up", "-d", "--wait", files=files)
    assert up.returncode == 0, up.stderr
    yield
    compose("blueforge-insecure", "down", "-v", "--remove-orphans", files=files)


def test_secure_stack_passes_structural_controls(tmp_path):
    results = verify("local", tmp_path, STRUCTURAL)
    assert {cid: r.status for cid, r in results.items()} == {cid: Status.PASS for cid in STRUCTURAL}


def test_runner_detects_seeded_weaknesses(tmp_path, insecure_stack):
    results = verify("lab-insecure", tmp_path, STRUCTURAL)
    status = {cid: r.status for cid, r in results.items()}
    assert status["NET-001"] == Status.FAIL
    assert status["NET-002"] == Status.FAIL
    assert status["CTR-001"] == Status.FAIL
    assert status["DRF-001"] == Status.FAIL
    # Authorization lives in the API code, which the fixture does not change.
    assert status["SVC-002"] == Status.PASS

    failed = {cid: [o["name"] for o in r.observations if not o["ok"]] for cid, r in results.items()}
    # The db binding is configured but inactive (internal networks only): still a finding.
    assert "db: only allowlisted host ports (configured)" in failed["NET-001"]
    assert "db: only allowlisted host ports (effective)" not in failed["NET-001"]
    assert any(n.startswith("edge: only allowlisted host ports") for n in failed["NET-001"])
    assert failed["NET-002"] == ["app_net -> db:5432"]
    for weakness in (
        "api: runs as non-root user",
        "api: not privileged",
        "api: adds no capabilities",
        "api: no-new-privileges",
        "api: read-only root filesystem",
    ):
        assert weakness in failed["CTR-001"], json.dumps(failed["CTR-001"])
    assert set(failed["DRF-001"]) == {
        "api: running config matches definition",
        "db: running config matches definition",
        "edge: running config matches definition",
    }
