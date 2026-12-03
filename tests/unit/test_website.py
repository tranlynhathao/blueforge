"""The evidence site is built only from verifiable material and refuses
anything else. Tamper tests run on a clone of the committed repository."""

import json
import re
import subprocess
from pathlib import Path

import pytest

from blueforge.context import REPO_ROOT
from blueforge.website import Builder, SiteError, build_site, compact


@pytest.fixture(scope="module")
def built(tmp_path_factory) -> Path:
    return build_site(REPO_ROOT, tmp_path_factory.mktemp("site") / "dist")


@pytest.fixture
def clone(tmp_path) -> Path:
    dest = tmp_path / "repo"
    subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(REPO_ROOT), str(dest)], check=True)
    return dest


def problems(repo: Path, out: Path) -> list[str]:
    with pytest.raises(SiteError) as e:
        build_site(repo, out)
    return e.value.problems


def test_every_published_run_gets_a_page(built):
    index = json.loads((REPO_ROOT / "evidence/index.json").read_text())["runs"]
    for r in index:
        assert (built / "runs" / f"{r['run_id']}.html").is_file()
        assert (built / "runs" / r["run_id"] / "manifest.json").is_file()


def test_environments_are_not_merged_into_a_percentage(built):
    for page in ("index.html", "controls.html"):
        text = re.sub(r"<style.*?</style>", "", (built / page).read_text(), flags=re.S)
        assert not re.search(r"\d\s*%", text), page


def test_aws_controls_without_runs_are_not_tested_not_passing(built):
    html = (built / "cloud.html").read_text()
    section = html.split('id="aws-status"', 1)[1]
    assert "st-NOT_TESTED" in section
    if not any(
        r["environment_kind"] == "aws" for r in json.loads((REPO_ROOT / "evidence/index.json").read_text())["runs"]
    ):
        assert "st-PASS" not in section


def test_no_external_resources(built):
    for f in built.rglob("*.html"):
        text = f.read_text()
        assert not re.search(r'(src|href)="(https?:)?//(?!github\.com)', text), f


def test_the_committed_tree_builds_cleanly(clone, tmp_path):
    assert (build_site(clone, tmp_path / "out") / "index.html").is_file()


def test_tampered_evidence_blocks_the_build(clone, tmp_path):
    run = sorted((clone / "evidence/runs").iterdir())[0]
    target = next(p for p in (run / "evidence").rglob("*") if p.is_file())
    target.write_text(target.read_text() + " ")
    assert any("hash mismatch" in p for p in problems(clone, tmp_path / "out"))


def test_unindexed_run_directory_blocks_the_build(clone, tmp_path):
    index = clone / "evidence/index.json"
    doc = json.loads(index.read_text())
    doc["runs"] = doc["runs"][1:]
    index.write_text(json.dumps(doc))
    assert any("not listed in index.json" in p for p in problems(clone, tmp_path / "out"))


@pytest.mark.parametrize(
    "line, problem",
    [
        ("See run `20991231T000000Z-verify-local-abcdef`.", "unpublished run"),
        ("Covered by NET-999.", "unknown control NET-999"),
        ("Fixed in commit `deadbee`.", "unknown commit deadbee"),
        ("See [the plan](docs/NO_SUCH_FILE.md).", "missing path"),
    ],
)
def test_invalid_references_in_documents_block_the_build(clone, tmp_path, line, problem):
    doc = clone / "docs/FINDINGS.md"
    doc.write_text(doc.read_text() + "\n" + line + "\n")
    assert any(problem in p for p in problems(clone, tmp_path / "out"))


def test_ci_runs_require_real_github_urls(clone, tmp_path):
    (clone / "evidence/ci-runs.json").write_text(
        json.dumps([{"workflow": "ci", "url": "file:///x", "commit": "HEAD", "conclusion": "success"}])
    )
    assert any("GitHub URL" in p for p in problems(clone, tmp_path / "out"))


def test_markdown_raw_html_is_not_rendered():
    b = Builder(REPO_ROOT)
    b.load()
    html = b.render_md("<script>alert(1)</script>", "docs/x.md", {})
    assert "<script>" not in html


def test_compact_formatting():
    assert compact({"a": [], "b": 1}) == "a: none, b: 1"


def test_status_values_from_records_are_escaped():
    from blueforge.website import status_html

    out = str(status_html("<img src=x onerror=alert(1)>"))
    assert "<img" not in out and "st-UNKNOWN" in out
    assert "st-PASS" in str(status_html("PASS"))
