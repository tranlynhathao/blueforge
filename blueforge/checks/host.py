"""Linux host baseline checks, executed through Ansible.

The baseline lives in configuration/ansible. These checks never change the
target: `host_converged` runs the playbook in check mode, `host_audit` runs a
read-only audit script. Applying the baseline is a drill (`blueforge drill
--scenario baseline`), because it changes state.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from ..model import CheckOutcome, CheckPrerequisiteMissing
from ..spec import ParamSpec, SpecError
from . import Check, register

if TYPE_CHECKING:
    from ..context import RunContext

ANSIBLE_DIR = "configuration/ansible"
INVENTORY = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}\.yml$")
AUDIT_PREFIX = "BF_AUDIT_JSON "
HOST_STATUSES = {"PASS", "FAIL", "ERROR", "NOT_APPLICABLE"}


def inventory(ctx: RunContext) -> str:
    cfg = ctx.env.get("ansible") or {}
    inv = cfg.get("inventory")
    if not isinstance(inv, str) or not INVENTORY.match(inv):
        raise CheckPrerequisiteMissing("environment has no valid ansible.inventory")
    if not (ctx.repo_root / ANSIBLE_DIR / "inventories" / inv).is_file():
        raise CheckPrerequisiteMissing(f"inventory {inv} not found (copy the .example after terraform apply)")
    return f"inventories/{inv}"


def run_playbook(ctx: RunContext, playbook: str, check_mode: bool, timeout: float = 1800) -> dict[str, Any]:
    if playbook not in {"baseline.yml", "audit.yml"}:
        raise ValueError(f"unknown playbook {playbook}")
    argv = ["ansible-playbook", "-i", inventory(ctx), playbook]
    if check_mode:
        argv.append("--check")
    res = ctx.run(
        argv,
        timeout=timeout,
        cwd=ANSIBLE_DIR,
        env={"ANSIBLE_STDOUT_CALLBACK": "ansible.posix.json", "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"},
    )
    try:
        doc = json.loads(res.stdout)
    except ValueError as e:
        raise RuntimeError(
            f"ansible-playbook {playbook} produced no JSON (rc={res.returncode}): {res.stderr[-400:]}"
        ) from e
    doc["_returncode"] = res.returncode
    return doc


def play_stats(doc: dict[str, Any]) -> dict[str, dict[str, int]]:
    return {h: {k: int(v) for k, v in s.items()} for h, s in (doc.get("stats") or {}).items()}


def changed_tasks(doc: dict[str, Any]) -> list[str]:
    out = []
    for play in doc.get("plays", []):
        for task in play.get("tasks", []):
            for host, r in (task.get("hosts") or {}).items():
                if r.get("changed"):
                    out.append(f"{host}: {task['task']['name']}")
    return out


def audit_documents(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract the audit JSON each host printed. Validates the shape so a
    malformed or truncated audit cannot be read as a pass."""
    found: dict[str, dict[str, Any]] = {}
    for play in doc.get("plays", []):
        for task in play.get("tasks", []):
            for host, r in (task.get("hosts") or {}).items():
                msg = r.get("msg")
                if isinstance(msg, str) and msg.startswith(AUDIT_PREFIX):
                    audit = json.loads(msg[len(AUDIT_PREFIX) :])
                    checks = audit.get("checks")
                    if not isinstance(checks, list) or not checks:
                        raise RuntimeError(f"{host}: audit has no checks")
                    for c in checks:
                        if c.get("status") not in HOST_STATUSES or not re.match(r"^LNX-[A-Z]+-\d{2}$", c.get("id", "")):
                            raise RuntimeError(f"{host}: malformed audit entry {c!r:.120}")
                    found[host] = audit
    return found


@register
class HostConverged(Check):
    """The host already matches the baseline: Ansible in check mode reports no
    task that would change anything, and nothing fails."""

    type = "host_converged"
    params = ParamSpec(required={}, optional={})
    env_kinds = frozenset({"linux-lab", "aws"})

    def run(self, ctx, control, store):
        out = CheckOutcome()
        doc = run_playbook(ctx, "baseline.yml", check_mode=True)
        stats = play_stats(doc)
        changes = changed_tasks(doc)
        if not stats:
            raise RuntimeError("no hosts in play recap")
        for host, s in stats.items():
            out.observe(
                f"{host}: no failed or unreachable tasks", s.get("failures", 0) + s.get("unreachable", 0) == 0, 0, s
            )
            out.observe(f"{host}: check mode reports no changes", s.get("changed", 0) == 0, 0, s.get("changed"))
        out.evidence.append(store.write(control.id, "check-mode.json", {"stats": stats, "would_change": changes}))
        return out


@register
class HostAudit(Check):
    """Run the read-only baseline audit. File-scope items must pass; runtime
    and cloud items must pass where the host kind can verify them. Items the
    host kind cannot verify are recorded as not applicable, never as passes."""

    type = "host_audit"
    params = ParamSpec(required={"expect_host_kind": str}, optional={"min_checked": int})
    env_kinds = frozenset({"linux-lab", "aws"})

    def validate_values(self, where, params):
        if params["expect_host_kind"] not in {"container", "ec2"}:
            raise SpecError(f"{where}: expect_host_kind must be container or ec2")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        doc = run_playbook(ctx, "audit.yml", check_mode=False, timeout=900)
        audits = audit_documents(doc)
        if not audits:
            raise RuntimeError("audit produced no result")
        expect = control.params["expect_host_kind"]
        wanted_kind = ctx.env.get("ansible", {}).get("host_kind", expect)
        if wanted_kind != expect:
            raise SpecError(f"control expects {expect} hosts but the environment declares {wanted_kind}")
        not_applicable = []
        for host, audit in audits.items():
            out.observe(
                f"{host}: audited as {expect}", audit.get("host_kind") == expect, expect, audit.get("host_kind")
            )
            checked = 0
            for c in audit["checks"]:
                if c["status"] == "NOT_APPLICABLE":
                    not_applicable.append(f"{host} {c['id']} ({c['scope']}): {c['observed']}")
                    continue
                checked += 1
                out.observe(f"{host} {c['id']}: {c['title']}", c["status"] == "PASS", "PASS", c["observed"])
            out.observe(
                f"{host}: at least {control.params.get('min_checked', 1)} items verified",
                checked >= control.params.get("min_checked", 1),
                control.params.get("min_checked", 1),
                checked,
            )
        out.evidence.append(store.write(control.id, "host-audit.json", audits))
        out.evidence.append(store.write(control.id, "not-applicable.json", not_applicable))
        verified = sum(1 for o in out.observations if " LNX-" in o.name)
        failed = sum(1 for o in out.observations if " LNX-" in o.name and not o.ok)
        out.summary = f"{verified} item(s) verified ({failed} failed), {len(not_applicable)} not applicable on {expect}"
        return out
