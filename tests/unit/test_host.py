"""Host baseline checks: parsing of Ansible JSON output and verdict rules.

These tests use recorded-shape Ansible output; they prove the runner's
decision logic, not the state of any host."""

import json
from pathlib import Path

import pytest

from blueforge.checks import REGISTRY
from blueforge.checks.host import audit_documents, changed_tasks
from blueforge.context import CommandResult, RunContext
from blueforge.evidence import EvidenceStore, new_run_id
from blueforge.model import Status
from blueforge.redact import Redactor
from blueforge.runner import execute_control
from blueforge.spec import Control


def audit_msg(checks, kind="container"):
    return "BF_AUDIT_JSON " + json.dumps({"host_kind": kind, "checks": checks})


def item(cid, status, scope="file"):
    return {"id": cid, "title": cid, "cis": "x", "scope": scope, "status": status, "observed": "o"}


def playbook_doc(msg=None, changed=0, failures=0, changed_task=None):
    hosts = {"h1": {"msg": msg}} if msg else {"h1": {"changed": bool(changed_task)}}
    tasks = [{"task": {"name": changed_task or "Emit audit result"}, "hosts": hosts}]
    return {
        "plays": [{"tasks": tasks}],
        "stats": {"h1": {"ok": 5, "changed": changed, "failures": failures, "unreachable": 0, "skipped": 0}},
    }


class FakeAnsible:
    def __init__(self, doc):
        self.doc = doc
        self.calls = []

    def __call__(self, argv, timeout=60, check_tool=True, env=None, cwd=None):
        self.calls.append((argv, env, cwd))
        return CommandResult(argv, 0, json.dumps(self.doc), "")


@pytest.fixture
def env(tmp_path: Path):
    inv = tmp_path / "configuration/ansible/inventories"
    inv.mkdir(parents=True)
    (inv / "lab-container.yml").write_text("all: {}\n")
    ctx = RunContext(
        env_name="linux-lab",
        env={"kind": "linux-lab", "ansible": {"inventory": "lab-container.yml", "host_kind": "container"}},
        repo_root=tmp_path,
        redactor=Redactor(),
    )
    store = EvidenceStore(tmp_path / "runs", new_run_id("test"), Redactor())
    store.create()
    return ctx, store


def run(env, monkeypatch, doc, check_type, params):
    ctx, store = env
    fake = FakeAnsible(doc)
    monkeypatch.setattr(ctx, "run", fake)
    c = Control("LNX-999", "t", "host_hardening", "high", ("linux-lab",), "r", check_type, params)
    return execute_control(ctx, c, store), fake


def test_audit_parser_rejects_malformed_entries():
    with pytest.raises(RuntimeError, match="malformed"):
        audit_documents(playbook_doc(audit_msg([item("LNX-PERM-01", "OK")])))
    with pytest.raises(RuntimeError, match="malformed"):
        audit_documents(playbook_doc(audit_msg([item("PERM-01", "PASS")])))
    with pytest.raises(RuntimeError, match="no checks"):
        audit_documents(playbook_doc(audit_msg([])))


def test_not_applicable_items_are_never_counted_as_passes(env, monkeypatch):
    checks = [item("LNX-PERM-01", "PASS"), item("LNX-KRN-02", "NOT_APPLICABLE", "runtime")]
    result, _ = run(
        env,
        monkeypatch,
        playbook_doc(audit_msg(checks)),
        "host_audit",
        {"expect_host_kind": "container", "min_checked": 2},
    )
    assert result.status == Status.FAIL  # only 1 item verified, 2 required
    assert "1 item(s) verified" in result.summary and "1 not applicable" in result.summary


def test_a_failing_audit_item_fails_the_control(env, monkeypatch):
    checks = [item("LNX-PERM-01", "PASS"), item("LNX-PERM-02", "FAIL")]
    result, _ = run(env, monkeypatch, playbook_doc(audit_msg(checks)), "host_audit", {"expect_host_kind": "container"})
    assert result.status == Status.FAIL


def test_audit_from_the_wrong_host_kind_fails(env, monkeypatch):
    checks = [item("LNX-PERM-01", "PASS")]
    result, _ = run(
        env, monkeypatch, playbook_doc(audit_msg(checks, kind="ec2")), "host_audit", {"expect_host_kind": "container"}
    )
    assert result.status == Status.FAIL


def test_converged_fails_when_check_mode_would_change(env, monkeypatch):
    doc = playbook_doc(changed=1, changed_task="Kernel parameters")
    result, fake = run(env, monkeypatch, doc, "host_converged", {})
    assert result.status == Status.FAIL
    argv, envvars, cwd = fake.calls[0]
    assert argv[-1] == "--check" and cwd == "configuration/ansible"
    assert envvars["ANSIBLE_STDOUT_CALLBACK"] == "ansible.posix.json"
    assert changed_tasks(doc) == ["h1: Kernel parameters"]


def test_converged_passes_with_no_changes(env, monkeypatch):
    result, _ = run(env, monkeypatch, playbook_doc(changed=0), "host_converged", {})
    assert result.status == Status.PASS


def test_host_checks_do_not_run_against_the_compose_environment():
    assert "local" not in REGISTRY["host_audit"].env_kinds
    assert "local" not in REGISTRY["host_converged"].env_kinds


def test_missing_inventory_is_not_tested(tmp_path, monkeypatch):
    ctx = RunContext(
        env_name="aws",
        env={"kind": "aws", "ansible": {"inventory": "aws.yml"}},
        repo_root=tmp_path,
        redactor=Redactor(),
    )
    store = EvidenceStore(tmp_path / "runs", new_run_id("test"), Redactor())
    store.create()
    c = Control("LNX-999", "t", "host_hardening", "high", ("aws",), "r", "host_converged", {})
    assert execute_control(ctx, c, store).status == Status.NOT_TESTED
