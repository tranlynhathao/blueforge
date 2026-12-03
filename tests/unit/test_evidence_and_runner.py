import json
from pathlib import Path
from typing import ClassVar

import pytest

from blueforge.checks import REGISTRY, Check
from blueforge.context import RunContext
from blueforge.evidence import EvidenceStore, new_run_id, verify_run
from blueforge.model import CheckOutcome, CheckPrerequisiteMissing, ExitCode, Status, aggregate_exit_code
from blueforge.redact import Redactor
from blueforge.runner import execute_control
from blueforge.spec import Control, ParamSpec


class FakeCheck(Check):
    type = "fake"
    params = ParamSpec()
    env_kinds: ClassVar = frozenset({"local"})
    behaviour = "pass"

    def run(self, ctx, control, store):
        out = CheckOutcome()
        if self.behaviour == "missing":
            raise CheckPrerequisiteMissing("tool not installed: x")
        if self.behaviour == "crash":
            raise ValueError("boom")
        if self.behaviour == "no-evidence":
            out.observe("x", True)
            return out
        out.observe("x", self.behaviour == "pass", True, self.behaviour == "pass")
        out.evidence.append(store.write(control.id, "e.json", {"secret": "Bearer abcdefghijklmnop"}))
        return out


@pytest.fixture
def fake(monkeypatch):
    chk = FakeCheck()
    monkeypatch.setitem(REGISTRY, "fake", chk)
    return chk


def control(envs=("local",)) -> Control:
    return Control("TST-001", "t", "logging", "low", envs, "r", "fake", {})


def ctx(tmp_path: Path, kind="local") -> RunContext:
    return RunContext(env_name=kind, env={"kind": kind}, repo_root=tmp_path, redactor=Redactor())


def store(tmp_path: Path) -> EvidenceStore:
    s = EvidenceStore(tmp_path / "runs", new_run_id("test"), Redactor())
    s.create()
    return s


@pytest.mark.parametrize(
    "behaviour, status",
    [
        ("pass", Status.PASS),
        ("fail", Status.FAIL),
        ("missing", Status.NOT_TESTED),
        ("crash", Status.ERROR),
        ("no-evidence", Status.ERROR),
    ],
)
def test_status_mapping(tmp_path, fake, behaviour, status):
    fake.behaviour = behaviour
    r = execute_control(ctx(tmp_path), control(), store(tmp_path))
    assert r.status == status


def test_not_applicable_and_unsupported_kind(tmp_path, fake):
    assert execute_control(ctx(tmp_path), control(("aws",)), store(tmp_path)).status == Status.NOT_APPLICABLE
    r = execute_control(ctx(tmp_path, "aws"), control(("aws",)), store(tmp_path))
    assert r.status == Status.NOT_TESTED


def test_evidence_is_redacted_before_write(tmp_path, fake):
    s = store(tmp_path)
    r = execute_control(ctx(tmp_path), control(), s)
    text = (s.root / r.evidence[0]["path"]).read_text()
    assert "abcdefghijklmnop" not in text and "REDACTED:bearer_token" in text


def _finish(s: EvidenceStore, results):
    s.write_json("run.json", {"run_id": s.run_id})
    counts: dict[str, int] = {}
    for r in results:
        counts[r.status.value] = counts.get(r.status.value, 0) + 1
    s.write_json("results.json", {"counts": counts, "results": [r.to_dict() for r in results]})  # as the runner does
    s.finalize()


def test_integrity_detects_tampering_missing_and_unlisted(tmp_path, fake):
    s = store(tmp_path)
    r = execute_control(ctx(tmp_path), control(), s)
    _finish(s, [r])
    runs = tmp_path / "runs"
    assert verify_run(runs, s.run_id) == []

    ev = s.root / r.evidence[0]["path"]
    ev.write_text(ev.read_text() + " ")
    assert any("hash mismatch" in p for p in verify_run(runs, s.run_id))

    ev.unlink()
    assert any("missing evidence" in p for p in verify_run(runs, s.run_id))

    (s.root / "evidence" / "planted.txt").write_text("x")
    assert any("unlisted" in p for p in verify_run(runs, s.run_id))


def test_integrity_rejects_pass_without_evidence_and_path_escape(tmp_path, fake):
    s = store(tmp_path)
    r = execute_control(ctx(tmp_path), control(), s)
    _finish(s, [r])
    results = json.loads((s.root / "results.json").read_text())
    results["results"][0]["evidence"] = []
    (s.root / "results.json").write_text(json.dumps(results))
    assert any("without evidence" in p for p in verify_run(tmp_path / "runs", s.run_id))
    results["results"][0]["evidence"] = [{"path": "../../outside", "sha256": "0"}]
    (s.root / "results.json").write_text(json.dumps(results))
    assert any("escapes" in p for p in verify_run(tmp_path / "runs", s.run_id))


def test_unsafe_evidence_names_rejected(tmp_path):
    s = store(tmp_path)
    for bad in ("../x", "a/b", ".hidden", ""):
        with pytest.raises(Exception, match="unsafe"):
            s.write("TST-001", bad, "x")


@pytest.mark.parametrize(
    "statuses, strict, code",
    [
        ([Status.PASS, Status.NOT_APPLICABLE], False, ExitCode.OK),
        ([Status.PASS, Status.NOT_TESTED], False, ExitCode.OK),
        ([Status.PASS, Status.NOT_TESTED], True, ExitCode.CHECK_ERROR),
        ([Status.ERROR, Status.PASS], False, ExitCode.CHECK_ERROR),
        ([Status.ERROR, Status.FAIL], False, ExitCode.CONTROL_FAILED),
    ],
)
def test_exit_codes(statuses, strict, code):
    assert aggregate_exit_code(statuses, strict) == code


def _recorded_run(tmp_path, fake, dirty: bool):
    s = store(tmp_path)
    r = execute_control(ctx(tmp_path), control(), s)
    s.write_json("run.json", {"run_id": s.run_id, "kind": "verify", "source": {"commit": "abc", "dirty": dirty}})
    s.write_json("results.json", {"results": [r.to_dict()], "counts": {"PASS": 1}})
    s.finalize()
    return s


def test_publish_refuses_dirty_and_secret_bearing_runs(tmp_path, fake):
    from blueforge.publish import PublishError, publish

    c = ctx(tmp_path)
    s = _recorded_run(tmp_path, fake, dirty=True)
    with pytest.raises(PublishError, match="modified working tree"):
        publish(c, tmp_path / "runs", s.run_id, "x")

    s2 = _recorded_run(tmp_path, fake, dirty=False)
    leaked = s2.root / "notes.json"
    leaked.write_text('{"note": "AKIAIOSFODNN7EXAMPLE"}')  # outside evidence/: caught by the secret scan
    with pytest.raises(PublishError, match="secret pattern"):
        publish(c, tmp_path / "runs", s2.run_id, "x")
    leaked.unlink()

    ev = next((s2.root / "evidence").rglob("*.json"))
    original = ev.read_text()
    ev.write_text(original + " ")
    with pytest.raises(PublishError, match="integrity"):
        publish(c, tmp_path / "runs", s2.run_id, "x")
    ev.write_text(original)

    dest = publish(c, tmp_path / "runs", s2.run_id, "clean run")
    index = json.loads((tmp_path / "evidence" / "index.json").read_text())
    assert dest.is_dir() and index["runs"][0]["label"] == "clean run"
    with pytest.raises(PublishError, match="already published"):
        publish(c, tmp_path / "runs", s2.run_id, "again")


def test_check_evidence_detects_index_and_directory_mismatch(tmp_path, fake):
    from blueforge.publish import publish, verify_published

    s = _recorded_run(tmp_path, fake, dirty=False)
    publish(ctx(tmp_path), tmp_path / "runs", s.run_id, "clean run")
    assert verify_published(tmp_path) == []
    import shutil

    shutil.rmtree(tmp_path / "evidence" / "runs" / s.run_id)  # e.g. never committed
    assert any("run directory is missing" in p for p in verify_published(tmp_path))
