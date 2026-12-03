"""Tampering with a copy of the committed evidence must be detected."""

import json
import shutil
from pathlib import Path

import pytest

from blueforge.publish import verify_published

REPO = Path(__file__).parents[2]
VERIFY = "20261203T032359Z-verify-local-bc3aa1"
DRILL = "20261203T024923Z-drill-waf-96013c"


@pytest.fixture
def copy(tmp_path):
    shutil.copytree(REPO / "evidence", tmp_path / "evidence")
    assert verify_published(tmp_path) == []
    return tmp_path


def edit_json(path: Path, fn) -> None:
    data = json.loads(path.read_text())
    fn(data)
    path.write_text(json.dumps(data, indent=2))


def test_flipping_a_verdict_is_detected(copy):
    def flip(results):
        r = results["results"][0]
        r["status"] = "FAIL" if r["status"] == "PASS" else "PASS"

    edit_json(copy / "evidence/runs" / VERIFY / "results.json", flip)
    problems = verify_published(copy)
    assert any("observation" in p for p in problems)


def test_editing_a_file_only_the_manifest_lists_is_detected(copy):
    run = copy / "evidence/runs" / DRILL
    manifest = json.loads((run / "manifest.json").read_text())["files"]
    results = json.loads((run / "results.json").read_text())
    referenced = {e["path"] for r in results["results"] for e in r.get("evidence", [])}
    unreferenced = sorted(set(manifest) - referenced)
    target = run / (unreferenced[0] if unreferenced else sorted(manifest)[0])
    target.write_text(target.read_text() + " ")
    assert any("hash mismatch" in p for p in verify_published(copy))


def test_index_that_disagrees_with_the_run_is_detected(copy):
    def bump(index):
        entry = next(r for r in index["runs"] if r["run_id"] == VERIFY)
        entry["counts"]["PASS"] += 1

    edit_json(copy / "evidence/index.json", bump)
    assert any("index.json counts disagree" in p for p in verify_published(copy))


def test_index_drill_status_that_disagrees_with_the_run_is_detected(copy):
    def flip(index):
        entry = next(r for r in index["runs"] if r["run_id"] == DRILL)
        entry["status"] = "FAIL" if entry["status"] == "PASS" else "PASS"

    edit_json(copy / "evidence/index.json", flip)
    assert any("drill status disagrees" in p for p in verify_published(copy))


def test_drill_record_status_that_disagrees_with_the_result_is_detected(copy):
    # drill.json is not in the manifest, and the site shows its status
    def flip(drill):
        drill["status"] = "FAIL" if drill["status"] == "PASS" else "PASS"

    edit_json(copy / "evidence/runs" / DRILL / "drill.json", flip)
    assert any("drill.json status disagrees" in p for p in verify_published(copy))


def test_drill_filed_under_another_scenario_is_detected(copy):
    edit_json(copy / "evidence/runs" / DRILL / "drill.json", lambda d: d.update(scenario="canary"))
    assert any("drill.json scenario disagrees" in p for p in verify_published(copy))

    def move(index):
        entry = next(r for r in index["runs"] if r["run_id"] == DRILL)
        entry["scenario"] = "canary"

    edit_json(copy / "evidence/runs" / DRILL / "drill.json", lambda d: d.update(scenario="waf"))
    edit_json(copy / "evidence/index.json", move)
    assert any("drill scenario disagrees" in p for p in verify_published(copy))


@pytest.mark.parametrize("content", ['{"status": "PA', "[1, 2]"])
def test_malformed_drill_record_is_reported_not_fatal(copy, content):
    (copy / "evidence/runs" / DRILL / "drill.json").write_text(content)
    problems = verify_published(copy)
    assert any("drill.json is not a JSON object" in p for p in problems)
