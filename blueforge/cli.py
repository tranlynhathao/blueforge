"""blueforge command line.

    blueforge validate                         validate control and detection specs
    blueforge list                             list controls
    blueforge verify --environment local       execute controls, record evidence, render report
    blueforge drill --scenario waf             run a controlled detection drill
    blueforge report --run-id <id>             re-render a report and re-verify evidence integrity
    blueforge runs                             list recorded runs
    blueforge publish --run-id <id> --label .. promote a clean, verified run to evidence/
    blueforge check-evidence                   re-verify every committed evidence run
    blueforge plan-review --plan F -e aws      check `terraform show -json` output against the approved inventory
    blueforge plan-review --state F -e aws     after apply: check every policy as applied
    blueforge aws-leftovers -e aws             after terraform destroy: list BlueForge resources still present
    blueforge site [--out DIR]                 build the static evidence website (fails on invalid evidence)

Exit codes: 0 ok, 1 control failed, 2 check error (or NOT_TESTED with
--strict), 3 invalid specification or usage, 4 evidence integrity failure.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .context import REPO_ROOT, EnvironmentError_, load_environment
from .detect import load_rules
from .drills import SCENARIOS
from .evidence import EvidenceError, verify_run
from .model import ExitCode, Status, aggregate_exit_code
from .spec import SpecError


def _p(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def cmd_validate(args) -> int:
    from .runner import load_all

    controls = load_all(REPO_ROOT)
    rules = load_rules(REPO_ROOT / "detections")
    print(f"{len(controls)} controls and {len(rules)} threshold detection rules are valid")
    return ExitCode.OK


def cmd_list(args) -> int:
    from .runner import load_all

    for c in load_all(REPO_ROOT):
        print(f"{c.id:9} {c.family:22} {c.severity:8} {','.join(c.environments):10} {c.title}")
    return ExitCode.OK


def cmd_verify(args) -> int:
    from .report import render
    from .runner import load_all, run_verify

    controls = load_all(REPO_ROOT)
    only = set(args.control) if args.control else None
    if only and not only <= {c.id for c in controls}:
        _p(f"unknown control id(s): {sorted(only - {c.id for c in controls})}")
        return ExitCode.INVALID_SPEC
    ctx = load_environment(args.environment)
    store, results = run_verify(ctx, args.runs_dir, controls, only, progress=_p)
    report, problems = render(args.runs_dir, store.run_id)
    counts = {s.value: sum(1 for r in results if r.status == s) for s in Status}
    print(
        json.dumps(
            {"run_id": store.run_id, "counts": counts, "report": str(report), "integrity_problems": problems}, indent=2
        )
    )
    if problems:
        return ExitCode.EVIDENCE_INVALID
    return aggregate_exit_code([r.status for r in results], strict=args.strict)


def cmd_drill(args) -> int:
    from .drills import run_drill
    from .report import render

    ctx = load_environment(args.environment)
    store, drill = run_drill(ctx, args.runs_dir, args.scenario, progress=_p)
    report, problems = render(args.runs_dir, store.run_id)
    print(
        json.dumps(
            {"run_id": store.run_id, "status": drill["status"], "report": str(report), "integrity_problems": problems},
            indent=2,
        )
    )
    if problems:
        return ExitCode.EVIDENCE_INVALID
    return aggregate_exit_code([Status(drill["status"])], strict=args.strict)


def cmd_report(args) -> int:
    from .report import render

    report, problems = render(args.runs_dir, args.run_id)
    print(json.dumps({"run_id": args.run_id, "report": str(report), "integrity_problems": problems}, indent=2))
    return ExitCode.EVIDENCE_INVALID if problems else ExitCode.OK


def cmd_publish(args) -> int:
    from .publish import PublishError, publish

    ctx = load_environment(args.environment)
    try:
        dest = publish(ctx, args.runs_dir, args.run_id, args.label)
    except PublishError as e:
        _p(f"refusing to publish: {e}")
        return ExitCode.EVIDENCE_INVALID
    print(dest)
    return ExitCode.OK


def cmd_check_evidence(args) -> int:
    from .publish import verify_published

    problems = verify_published(REPO_ROOT)
    for p in problems:
        print(p)
    print(f"{len(problems)} integrity problem(s) in evidence/")
    return ExitCode.EVIDENCE_INVALID if problems else ExitCode.OK


def cmd_site(args) -> int:
    from .website import SiteError, build_site

    try:
        out = build_site(REPO_ROOT, args.out, args.repo_url)
    except SiteError as e:
        for p in e.problems:
            _p(p)
        _p(f"site not built: {len(e.problems)} problem(s)")
        return ExitCode.EVIDENCE_INVALID
    print(out)
    return ExitCode.OK


def cmd_plan_review(args) -> int:
    from .plan_review import review, review_state, source_problems

    ctx = load_environment(args.environment, REPO_ROOT)
    cfg = ctx.env.get("aws") or {}
    github = json.loads((REPO_ROOT / "infra/terraform/github-oidc.json").read_text())
    account_id, region = str(cfg.get("account_id")), cfg.get("region", "ap-southeast-1")
    counts = None
    if args.state:
        from .plan_review import source_addresses

        results = review_state(
            json.loads(args.state.read_text()),
            account_id=account_id,
            region=region,
            github=github,
            cidrs=list(cfg.get("allowed_https_cidrs") or []),
            expected=source_addresses(REPO_ROOT / "infra/terraform"),
        )
    else:
        plan = json.loads(args.plan.read_text())
        results, counts = review(
            plan,
            account_id=account_id,
            region=region,
            cidrs=list(cfg.get("allowed_https_cidrs") or []),
            allow_update=args.allow_update,
            github=github,
        )
        src = source_problems(REPO_ROOT / "infra/terraform", plan)
        # The verdict belongs to a committed source: the approval names this commit.
        import subprocess

        git = ["git", "-C", str(REPO_ROOT)]
        dirty = subprocess.run([*git, "status", "--porcelain", "--", "infra/terraform", "detections"],
                               capture_output=True, text=True, check=False)  # fmt: skip
        head = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
        if dirty.returncode or head.returncode:
            src.append("not a git checkout: the source cannot be tied to a commit")
        elif dirty.stdout.strip():
            src.append("uncommitted changes in infra/terraform or detections: " + dirty.stdout.split()[-1])
        else:
            print(f"source commit: {head.stdout.strip()}")
        results.append(
            ("Terraform source: matches the plan, policies are plain document references, no dynamic blocks", not src,
             "; ".join(src[:10]) or "ok")
        )  # fmt: skip
    for name, ok, detail in results:
        print(ctx.redactor.redact(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}"))
    if counts is not None:
        print(f"planned actions: {counts}")
    return ExitCode.OK if all(ok for _, ok, _ in results) else ExitCode.CONTROL_FAILED


def cmd_aws_leftovers(args) -> int:
    from .aws_teardown import blocking, find_leftovers

    ctx = load_environment(args.environment, REPO_ROOT)
    found = find_leftovers(ctx)
    print(ctx.redactor.redact(json.dumps({"found": found, "blocking": len(blocking(found))}, indent=2)))
    return ExitCode.CONTROL_FAILED if blocking(found) else ExitCode.OK


def cmd_runs(args) -> int:
    if not args.runs_dir.is_dir():
        return ExitCode.OK
    for d in sorted(args.runs_dir.iterdir()):
        if (d / "results.json").is_file():
            counts = json.loads((d / "results.json").read_text()).get("counts", {})
            ok = "ok" if not verify_run(args.runs_dir, d.name) else "INTEGRITY-FAIL"
            print(f"{d.name:55} {ok:15} {counts}")
    return ExitCode.OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="blueforge", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--runs-dir", type=Path, default=REPO_ROOT / "runs")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate").set_defaults(fn=cmd_validate)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    v = sub.add_parser("verify")
    v.add_argument("--environment", "-e", default="local")
    v.add_argument("--control", "-c", action="append", help="run only this control id (repeatable)")
    v.add_argument("--strict", action="store_true", help="treat NOT_TESTED as a failure")
    v.set_defaults(fn=cmd_verify)
    d = sub.add_parser("drill")
    d.add_argument("--scenario", "-s", required=True, choices=list(SCENARIOS))
    d.add_argument("--environment", "-e", default="local")
    d.add_argument("--strict", action="store_true")
    d.set_defaults(fn=cmd_drill)
    r = sub.add_parser("report")
    r.add_argument("--run-id", required=True)
    r.set_defaults(fn=cmd_report)
    sub.add_parser("runs").set_defaults(fn=cmd_runs)
    pb = sub.add_parser("publish", help="copy a verified run into the committed evidence/ directory")
    pb.add_argument("--run-id", required=True)
    pb.add_argument("--label", required=True, help="one-line description shown on the evidence site")
    pb.add_argument("--environment", "-e", default="local", help="environment whose secrets are scanned for")
    pb.set_defaults(fn=cmd_publish)
    sub.add_parser("check-evidence", help="verify integrity of every committed evidence run").set_defaults(
        fn=cmd_check_evidence
    )
    pr = sub.add_parser("plan-review", help="review terraform show -json output against the approved deployment")
    what = pr.add_mutually_exclusive_group(required=True)
    what.add_argument("--plan", type=Path, help="terraform show -json PLANFILE, before apply")
    what.add_argument("--state", type=Path, help="terraform show -json, right after apply")
    pr.add_argument("--environment", "-e", default="aws")
    pr.add_argument("--allow-update", action="store_true", help="permit in-place updates (not deletes)")
    pr.set_defaults(fn=cmd_plan_review)
    lo = sub.add_parser("aws-leftovers", help="read-only search for BlueForge resources left after destroy")
    lo.add_argument("--environment", "-e", default="aws")
    lo.set_defaults(fn=cmd_aws_leftovers)
    st = sub.add_parser("site", help="build the static evidence website from evidence/")
    st.add_argument("--out", type=Path, default=REPO_ROOT / "site/dist")
    st.add_argument("--repo-url", help="https://github.com/<owner>/<repo>, to link repository paths")
    st.set_defaults(fn=cmd_site)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args))
    except (SpecError, EnvironmentError_) as e:
        _p(f"error: {e}")
        return ExitCode.INVALID_SPEC
    except EvidenceError as e:
        _p(f"evidence error: {e}")
        return ExitCode.EVIDENCE_INVALID


if __name__ == "__main__":
    sys.exit(main())
