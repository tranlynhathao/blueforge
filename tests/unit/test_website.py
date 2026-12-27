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


def test_scrollable_blocks_are_keyboard_reachable(built):
    # axe rule scrollable-region-focusable: code blocks and table wrappers can
    # scroll sideways (phone widths), so each must be focusable.
    seen = 0
    for f in built.rglob("*.html"):
        for tag in re.findall(r"<pre[^>]*>|<div class=\"table-wrap\"[^>]*>", f.read_text()):
            seen += 1
            assert 'tabindex="0"' in tag, (f, tag)
    assert seen > 0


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


@pytest.mark.parametrize(
    "url",
    ["file:///x", "https://github.com/someone/blueforge", "https://github.com/someone/blueforge/actions"],
)
def test_ci_runs_require_an_actions_run_url(clone, tmp_path, url):
    (clone / "evidence/ci-runs.json").write_text(
        json.dumps([{"workflow": "ci", "url": url, "commit": "HEAD", "conclusion": "success"}])
    )
    assert any("not a GitHub Actions run URL" in p for p in problems(clone, tmp_path / "out"))


RUN_URL = "https://github.com/someone/blueforge/actions/runs/1"
ABSENT = "0123456789abcdef0123456789abcdef01234567"


def ci_run_problems(clone, tmp_path, **fields):
    run = {"workflow": "ci", "url": RUN_URL, "conclusion": "success", **fields}
    (clone / "evidence/ci-runs.json").write_text(json.dumps([run]))
    return [p for p in problems(clone, tmp_path / "out") if "ci-runs.json" in p]


def test_a_ci_run_must_cite_a_commit_of_this_history(clone, tmp_path):
    assert any("unknown commit" in p for p in ci_run_problems(clone, tmp_path, commit=ABSENT))


def test_a_run_on_an_unmerged_pull_request_may_cite_a_commit_outside_the_history(clone, tmp_path):
    run = {"workflow": "ci", "url": RUN_URL, "conclusion": "success", "commit": ABSENT, "pull_request": 2}
    (clone / "evidence/ci-runs.json").write_text(json.dumps([run]))
    assert (build_site(clone, tmp_path / "out") / "ci.html").is_file()


@pytest.mark.parametrize(
    ("fields", "problem"),
    [
        ({"commit": "98cffa0", "pull_request": 2}, "not a full commit id"),
        ({"commit": ABSENT, "pull_request": 0}, "invalid pull_request"),
        ({"commit": ABSENT, "pull_request": True}, "invalid pull_request"),
        ({"commit": ABSENT, "pull_request": "2"}, "invalid pull_request"),
    ],
)
def test_a_pull_request_run_still_needs_a_number_and_a_full_commit_id(clone, tmp_path, fields, problem):
    assert any(problem in p for p in ci_run_problems(clone, tmp_path, **fields))


def test_repo_url_must_be_a_plain_github_repository():
    with pytest.raises(ValueError):
        Builder(REPO_ROOT, 'https://github.com/a/b" onmouseover="x')


def test_raw_evidence_is_published_only_in_inert_formats(clone, tmp_path):
    out = tmp_path / "out"
    build_site(clone, out)
    raw_dirs = [d for d in (out / "runs").iterdir() if d.is_dir()]  # runs/<id>.html are generated pages
    suffixes = {f.suffix for d in raw_dirs for f in d.rglob("*") if f.is_file()}
    assert suffixes <= {".json", ".jsonl", ".txt"}
    page = next((out / "runs").glob("*verify-local-fa2ccd.html")).read_text()
    assert "nmap-ssl-enum-ciphers.xml.txt" in page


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
