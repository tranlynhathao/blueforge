"""Controlled detection drills.

Each drill generates a bounded, synthetic security event against the lab,
waits for it to appear in the real log path, evaluates the detection rule,
records the investigation data, performs (and verifies) the response step
where one exists, and restores the lab to its baseline. Every step is
timestamped in drill.json; the evidence files are hashed like any other run.
"""

from __future__ import annotations

import datetime as dt
import json
import time
from pathlib import Path
from typing import Any

from . import __version__, docker, waflog
from .checks.detection import generate_bola_probe
from .context import RunContext, host_platform, source_revision, tool_versions
from .detect import evaluate, load_rules
from .evidence import EvidenceStore, new_run_id, utcnow
from .httpclient import EdgeClient
from .model import CheckOutcome, CheckPrerequisiteMissing, ControlResult, Status
from .runner import spec_digest

SCENARIOS = ("waf", "authz", "cloud-change", "baseline")


class Timeline:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def add(self, step: str, detail: Any = "") -> None:
        self.items.append({"at": utcnow(), "step": step, "detail": detail})


def _since(seconds: int = 2) -> str:
    return (dt.datetime.now(dt.UTC) - dt.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _waf_events(records: dict[str, dict[str, Any]], access: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize audit records into detection events (the same shape the
    CloudWatch pipeline produces)."""
    events = []
    for rid, rec in records.items():
        if not rec.get("interrupted"):
            continue
        acc = access.get(rid, {})
        events.append(
            {
                "ts": acc.get("ts") or utcnow(),
                "event_type": "waf.blocked",
                "request_id": rid,
                "client_ip": acc.get("client_ip", "unknown"),
                "rule_ids": sorted({r["rule_id"] for r in rec["rules"] if r["rule_id"]}),
            }
        )
    return events


def drill_waf(ctx: RunContext, store: EvidenceStore, tl: Timeline, out: CheckOutcome) -> dict[str, Any]:
    client = EdgeClient(ctx)
    rule = load_rules(ctx.repo_root / "detections")["DET-WAF-001"]
    since = _since()
    ua = f"blueforge-drill/{store.run_id}"
    payloads = [
        ("sqli", "/api/v1/accounts/acc_alice01?sort=1%27%20UNION%20SELECT%20password%20FROM%20users--"),
        ("xss", "/api/v1/accounts/acc_alice01?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E"),
        ("path-traversal", "/api/v1/accounts/acc_alice01?file=../../../../etc/passwd"),
    ]
    tl.add("baseline", "legitimate request before the drill")
    base = client.request("GET", "/api/v1/accounts/acc_alice01", actor="alice", user_agent=ua)
    out.observe("baseline legitimate request succeeds", base.status == 200, 200, base.status)
    sent = []
    for name, path in payloads:
        r = client.request("GET", path, actor="alice", user_agent=ua)
        sent.append((name, r))
        tl.add(f"attack sent: {name}", {"request_id": r.request_id, "status": r.status})
    ids = {r.request_id for _, r in sent}
    records, seen, raw = waflog.wait_for_audit(ctx, ids, since, timeout=30)
    access = waflog.access_records(raw)
    latencies = {}
    for name, r in sent:
        out.observe(f"{name}: blocked at edge", r.status == 403, 403, r.status)
        rec = records.get(r.request_id)
        rules = sorted({x["rule_id"] for x in rec["rules"] if x["rule_id"]}) if rec else []
        out.observe(f"{name}: audit record with rule IDs", bool(rules), "rule IDs", rules)
        if r.request_id in seen:
            latencies[name] = round((seen[r.request_id] - r.sent_at) * 1000)
            tl.add(
                f"audit record observed: {name}",
                {"request_id": r.request_id, "rule_ids": rules, "send_to_log_ms": latencies[name]},
            )
    events = _waf_events({k: v for k, v in records.items() if k in ids}, access)
    alerts = evaluate(rule, events)
    tl.add("detection evaluated", {"rule": rule.id, "alerts": len(alerts)})
    out.observe(f"{rule.id} raised an alert", bool(alerts), ">= 1 alert", len(alerts))

    api_text = docker.logs(ctx, "api", since=since)
    api_ids = {e.get("request_id") for e in docker.json_lines(api_text)}
    leaked = sorted(ids & api_ids)
    out.observe("blocked requests never reached the API", not leaked, [], leaked)
    tl.add("investigation: backend exposure", {"blocked_ids_seen_by_api": leaked})

    after = client.request("GET", "/api/v1/accounts/acc_alice01", actor="alice", user_agent=ua)
    out.observe("legitimate traffic unaffected after drill", after.status == 200, 200, after.status)
    tl.add("post-drill verification", {"legit_status": after.status})

    out.evidence.append(store.write("DRILL-WAF", "attack-requests.json", [{"name": n, **r.summary()} for n, r in sent]))
    out.evidence.append(store.write("DRILL-WAF", "audit-records.json", {k: v for k, v in records.items() if k in ids}))
    out.evidence.append(store.write("DRILL-WAF", "edge-access.json", {k: v for k, v in access.items() if k in ids}))
    out.evidence.append(store.write("DRILL-WAF", "alerts.json", alerts))
    return {
        "objective": "A controlled SQLi/XSS/traversal request is blocked by CRS, recorded with rule and request "
        "IDs, raises DET-WAF-001, and never reaches the API.",
        "measurements": {
            "send_to_audit_record_ms": latencies,
            "note": "local Docker log driver polling at 0.5 s; upper bound includes poll interval",
        },
        "limitations": [
            "Local measurement only; CloudWatch ingestion latency is measured in the AWS drill.",
            "Payloads are well-known CRS test strings; this demonstrates the pipeline, not WAF bypass resistance.",
        ],
    }


def _set_actor_enabled(ctx: RunContext, actor: str, enabled: bool) -> None:
    """Revoke or restore an actor in the local token registry, in place so the
    bind-mounted secret sees the change, then restart the API to reload."""
    sdir = ctx.repo_root / ctx.env["secrets_dir"]
    reg = sdir / "api_tokens"
    lines = [ln for ln in reg.read_text().splitlines() if ln.strip()]
    prefix = f"usr_{actor}:"
    lines = [ln for ln in lines if not ln.startswith(prefix) and not ln.startswith(f"#revoked {prefix}")]
    import hashlib

    digest = hashlib.sha256(ctx.token(actor).encode()).hexdigest()
    lines.append(f"{prefix}{digest}" if enabled else f"#revoked {prefix}{digest}")
    with reg.open("w") as f:  # truncate in place: same inode for the bind mount
        f.write("\n".join(lines) + "\n")
    res = ctx.run(["docker", "compose", "-p", docker.project(ctx), "restart", "api"], timeout=60)
    if res.returncode != 0:
        raise RuntimeError(f"api restart failed: {res.stderr[:200]}")
    deadline = time.time() + 30
    while time.time() < deadline:
        state = ctx.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", docker.containers(ctx)["api"]["Id"]])
        if state.stdout.strip() == "healthy":
            return
        time.sleep(1)
    raise RuntimeError("api did not become healthy after restart")


def drill_authz(ctx: RunContext, store: EvidenceStore, tl: Timeline, out: CheckOutcome) -> dict[str, Any]:
    client = EdgeClient(ctx)
    rule = load_rules(ctx.repo_root / "detections")["DET-APP-001"]
    since = _since()
    tl.add("synthetic enumeration started", "usr_mallory requests 6 foreign account IDs; usr_bob reads own account")
    t_start = time.time()
    sent = generate_bola_probe(client, "mallory", "bob", 6)
    attacker = [r for w, r in sent if w == "attacker"]
    out.observe(
        "foreign-account requests denied (404, no existence leak)",
        all(r.status == 404 for r in attacker),
        404,
        sorted({r.status for r in attacker}),
    )
    tl.add("enumeration finished", {"attacker_request_ids": [r.request_id for r in attacker]})

    alerts: list[dict[str, Any]] = []
    deadline = time.time() + 20
    events: list[dict[str, Any]] = []
    while time.time() < deadline:
        events = docker.json_lines(docker.logs(ctx, "api", since=since))
        alerts = [a for a in evaluate(rule, events) if a.get("actor") == "usr_mallory"]
        if alerts:
            break
        time.sleep(0.5)
    t_detect = time.time()
    out.observe(f"{rule.id} fired for usr_mallory", bool(alerts), "alert", len(alerts))
    tl.add("alert raised", alerts[0] if alerts else "no alert")

    ids = {r.request_id for r in attacker}
    mallory_events = [e for e in events if e.get("request_id") in ids and e.get("event_type", "").startswith("authz")]
    allowed = [e for e in mallory_events if e.get("result") == "allow"]
    out.observe("investigation: no foreign object was returned", not allowed, [], allowed)
    tl.add(
        "investigation",
        {
            "targets": sorted({e.get("resource") for e in mallory_events}),
            "reasons": sorted({e.get("reason") for e in mallory_events}),
            "allowed_count": len(allowed),
        },
    )

    _set_actor_enabled(ctx, "mallory", False)
    tl.add("containment: usr_mallory token revoked and API reloaded")
    r_m = client.request("GET", "/api/v1/accounts/acc_mallory01", actor="mallory")
    r_b = client.request("GET", "/api/v1/accounts/acc_bob01", actor="bob")
    out.observe("containment: revoked token rejected", r_m.status == 401, 401, r_m.status)
    out.observe("containment: other actors unaffected", r_b.status == 200, 200, r_b.status)
    tl.add("containment verified", {"mallory_status": r_m.status, "bob_status": r_b.status})

    _set_actor_enabled(ctx, "mallory", True)
    r_m2 = client.request("GET", "/api/v1/accounts/acc_mallory01", actor="mallory")
    out.observe("lab restored to baseline", r_m2.status == 200, 200, r_m2.status)
    tl.add("lab restored", {"mallory_status": r_m2.status})

    out.evidence.append(
        store.write(
            "DRILL-AUTHZ",
            "api-events.jsonl",
            "\n".join(
                json.dumps(e, sort_keys=True) for e in events if e.get("request_id") in {r.request_id for _, r in sent}
            ),
        )
    )
    out.evidence.append(store.write("DRILL-AUTHZ", "alerts.json", alerts))
    out.evidence.append(
        store.write(
            "DRILL-AUTHZ",
            "containment.json",
            {"revoked_probe": r_m.summary(), "unaffected_probe": r_b.summary(), "restored_probe": r_m2.summary()},
        )
    )
    return {
        "objective": "Synthetic BOLA enumeration by one actor is denied by the API, detected by DET-APP-001 "
        "from structured logs, investigated by request ID, and contained by revoking the token.",
        "measurements": {
            "first_request_to_alert_seconds": round(t_detect - t_start, 2),
            "note": "local evaluation of the rule over Docker logs",
        },
        "limitations": [
            "Local token revocation requires an API restart; a production design would use short-lived tokens "
            "and a revocation list checked per request.",
            "Detection runs in the BlueForge engine locally; the AWS deployment evaluates the same pattern with a "
            "CloudWatch metric filter and alarm, measured separately.",
        ],
    }


def drill_baseline(ctx: RunContext, store: EvidenceStore, tl: Timeline, out: CheckOutcome) -> dict[str, Any]:
    """Apply the Ansible baseline twice with real execution. The first run may
    change the host; the second must change nothing (idempotency), and the
    read-only audit must pass afterwards."""
    from .checks.host import audit_documents, changed_tasks, play_stats, run_playbook

    runs = []
    for n in (1, 2):
        tl.add(f"apply-{n}-start", f"ansible-playbook baseline.yml (run {n})")
        doc = run_playbook(ctx, "baseline.yml", check_mode=False)
        stats = play_stats(doc)
        tl.add(f"apply-{n}-end", json.dumps(stats, sort_keys=True))
        runs.append({"run": n, "stats": stats, "changed_tasks": changed_tasks(doc), "returncode": doc["_returncode"]})
        out.evidence.append(store.write("DRILL-BASELINE", f"apply-{n}.json", runs[-1]))
        for host, st in stats.items():
            out.observe(f"run {n} {host}: no failures", st.get("failures", 0) + st.get("unreachable", 0) == 0, 0, st)
    for r in runs:
        out.observe(f"run {r['run']}: ansible-playbook exit code", r["returncode"] == 0, 0, r["returncode"])
    for host, st in runs[1]["stats"].items():
        out.observe(f"run 2 {host}: idempotent (changed == 0)", st.get("changed", 0) == 0, 0, st.get("changed"))
    audit_doc = run_playbook(ctx, "audit.yml", check_mode=False, timeout=900)
    out.observe("audit: ansible-playbook exit code", audit_doc["_returncode"] == 0, 0, audit_doc["_returncode"])
    audits = audit_documents(audit_doc)
    tl.add("audit", f"{len(audits)} host(s) audited")
    out.evidence.append(store.write("DRILL-BASELINE", "audit.json", audits))
    # every host must appear in both applies and the audit; a partial result fails
    hosts = [set(runs[0]["stats"]), set(runs[1]["stats"]), set(audits)]
    out.observe(
        "same hosts in both applies and the audit",
        bool(hosts[0]) and hosts[0] == hosts[1] == hosts[2],
        sorted(hosts[0]),
        [sorted(h) for h in hosts],
    )
    for host, audit in audits.items():
        failed = [c["id"] for c in audit["checks"] if c["status"] in {"FAIL", "ERROR"}]
        out.observe(f"{host}: audit has no failing item", not failed, [], failed)
    return {
        "changed_first_run": {h: s.get("changed") for h, s in runs[0]["stats"].items()},
        "changed_second_run": {h: s.get("changed") for h, s in runs[1]["stats"].items()},
    }


def run_drill(ctx: RunContext, runs_dir: Path, scenario: str, progress=None) -> tuple[EvidenceStore, dict[str, Any]]:
    store = EvidenceStore(runs_dir, new_run_id(f"drill-{scenario}"), ctx.redactor)
    store.create()
    meta = {
        "run_id": store.run_id,
        "kind": "drill",
        "scenario": scenario,
        "environment": ctx.env_name,
        "environment_kind": ctx.kind,
        "started_at": utcnow(),
        "blueforge_version": __version__,
        "source": source_revision(ctx.repo_root),
        "control_spec_sha256": spec_digest(ctx.repo_root),
        "platform": host_platform(),
        "tools": tool_versions(),
    }
    store.write_json("run.json", meta)
    tl = Timeline()
    out = CheckOutcome()
    info: dict[str, Any] = {}
    status = Status.ERROR
    summary = ""
    started = utcnow()
    try:
        if scenario == "baseline":
            if ctx.kind not in {"linux-lab", "aws"}:
                raise CheckPrerequisiteMissing("baseline drill needs a linux-lab or aws environment")
            info = drill_baseline(ctx, store, tl, out)
        elif scenario == "cloud-change":
            if ctx.kind != "aws":
                raise CheckPrerequisiteMissing("cloud-change drill needs the aws environment (CloudTrail/EventBridge)")
            from .aws_drills import drill_cloud_change

            info = drill_cloud_change(ctx, store, tl, out)
        elif ctx.kind != "local":
            raise CheckPrerequisiteMissing(f"{scenario} drill for aws is run via the aws log pipeline (P1)")
        elif scenario == "waf":
            info = drill_waf(ctx, store, tl, out)
        elif scenario == "authz":
            info = drill_authz(ctx, store, tl, out)
        status = Status.PASS if out.passed and out.evidence else Status.FAIL
        failed = [o.name for o in out.observations if not o.ok]
        summary = "all drill assertions held" if not failed else "failed: " + "; ".join(failed)
    except CheckPrerequisiteMissing as e:
        status, summary = Status.NOT_TESTED, str(e)
    except Exception as e:  # noqa: BLE001
        import traceback

        out.evidence.append(store.write(f"DRILL-{scenario.upper()}", "error.txt", traceback.format_exc()))
        status, summary = Status.ERROR, f"{type(e).__name__}: {e}"
    if progress:
        progress(f"drill {scenario}: {status.value} - {summary}")
    result = ControlResult(
        control_id=f"DRILL-{scenario.upper()}",
        title=f"Detection drill: {scenario}",
        family="detection",
        severity="high",
        status=status,
        summary=summary,
        started_at=started,
        finished_at=utcnow(),
        observations=[o.to_dict() for o in out.observations],
        evidence=[store.ref(e) for e in out.evidence],
    )
    drill = {"scenario": scenario, "status": status.value, "summary": summary, "timeline": tl.items, **info}
    store.write_json("drill.json", drill)
    meta["finished_at"] = utcnow()
    store.write_json("run.json", meta)
    store.write_json(
        "results.json", {"run_id": store.run_id, "counts": {status.value: 1}, "results": [result.to_dict()]}
    )
    store.finalize()
    return store, drill
