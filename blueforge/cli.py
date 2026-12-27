"""blueforge command line.

    blueforge validate                         validate control and detection specs
    blueforge list                             list controls
    blueforge verify --environment local       execute controls, record evidence, render report
    blueforge init --project NAME --out DIR    write a profile for another running Compose project
    blueforge verify --profile DIR             execute that profile's controls against that project
    blueforge detect --profile DIR --since 15m evaluate the profile's detection rules on recent logs (or --input FILE)
    blueforge detect-test --profile DIR        replay recorded events: every rule must fire and stay silent as recorded
    blueforge exercise --profile DIR           run traffic against the project and compare the rules that fired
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

from .context import REPO_ROOT, EnvironmentError_, RunContext, load_environment, load_profile
from .detect import load_rules
from .drills import SCENARIOS
from .evidence import EvidenceError, verify_run
from .model import ExitCode, Status, aggregate_exit_code
from .spec import SpecError


def _p(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _spec_root(args) -> Path:
    return args.profile.resolve() if getattr(args, "profile", None) else REPO_ROOT


def _context(args) -> RunContext:
    return load_profile(args.profile) if getattr(args, "profile", None) else load_environment(args.environment)


def cmd_validate(args) -> int:
    from .runner import load_all

    if args.profile:
        ctx = load_profile(args.profile)
        controls = load_all(ctx.spec_root)
        print(f"profile {ctx.env_name}: {len(controls)} controls are valid for project root {ctx.repo_root}")
        from .events import load_sources
        from .exercise import load_exercises, rules_of

        rules, sources = rules_of(ctx.spec_root), load_sources(ctx.env)
        missing = sorted({r.source for r in rules.values()} - set(sources))
        if missing:
            raise SpecError(f"detection rules read source(s) {missing} that environment.yaml does not describe")
        if rules:
            n = len(load_exercises(ctx.spec_root, rules)) if (ctx.spec_root / "exercises.yaml").is_file() else 0
            print(f"profile {ctx.env_name}: {len(rules)} detection rules, {len(sources)} event sources, {n} exercises")
        return ExitCode.OK
    controls = load_all(REPO_ROOT)
    rules = load_rules(REPO_ROOT / "detections")
    print(f"{len(controls)} controls and {len(rules)} threshold detection rules are valid")
    return ExitCode.OK


def cmd_list(args) -> int:
    from .runner import load_all

    for c in load_all(_spec_root(args)):
        print(f"{c.id:9} {c.family:22} {c.severity:8} {','.join(c.environments):10} {c.title}")
    return ExitCode.OK


def cmd_verify(args) -> int:
    from .report import render
    from .runner import load_all, run_verify

    ctx = _context(args)
    controls = load_all(ctx.spec_root)
    only = set(args.control) if args.control else None
    if only and not only <= {c.id for c in controls}:
        _p(f"unknown control id(s): {sorted(only - {c.id for c in controls})}")
        return ExitCode.INVALID_SPEC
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


def cmd_detect(args) -> int:
    from .exercise import rules_of, scan

    ctx = _context(args)
    rules = rules_of(ctx.spec_root)
    if args.rule:
        unknown = sorted(set(args.rule) - set(rules))
        if unknown:
            _p(f"unknown rule id(s): {unknown}")
            return ExitCode.INVALID_SPEC
        rules = {rid: rules[rid] for rid in args.rule}
    found = scan(ctx, rules, None if args.input else args.since, args.input)
    print(json.dumps({"rules": sorted(rules), **found.summary()}, indent=2, default=str))
    return ExitCode.CONTROL_FAILED if found.alerts and args.fail_on_alert else ExitCode.OK


def cmd_detect_test(args) -> int:
    from .exercise import replay_recordings

    ctx = _context(args)
    results = replay_recordings(ctx.spec_root, ctx.env)
    print(json.dumps(results, indent=2))
    statuses = {r["status"] for r in results}
    if "FAIL" in statuses:
        return ExitCode.CONTROL_FAILED
    return ExitCode.CHECK_ERROR if "UNTESTED" in statuses and args.strict else ExitCode.OK


def cmd_exercise(args) -> int:
    from .exercise import run_exercises
    from .report import render

    ctx = _context(args)
    store, results = run_exercises(ctx, args.runs_dir, set(args.only) if args.only else None, progress=_p)
    report, problems = render(args.runs_dir, store.run_id)
    counts = {s.value: sum(1 for r in results if r.status == s) for s in Status}
    print(
        json.dumps(
            {"run_id": store.run_id, "counts": counts, "report": str(report), "integrity_problems": problems}, indent=2
        )
    )
    if problems:
        return ExitCode.EVIDENCE_INVALID
    return aggregate_exit_code([r.status for r in results])


def cmd_init(args) -> int:
    from .redact import Redactor
    from .scaffold import ScaffoldError, build, discover, relative_root, write_profile

    env = {"kind": "local", "compose_project": args.project}
    probe = RunContext(env_name="init", env=env, repo_root=REPO_ROOT, redactor=Redactor())
    try:
        found = discover(probe)
        root = (args.root or Path(found.working_dir or "")).resolve()
        if not (args.root or found.working_dir) or not root.is_dir():
            raise ScaffoldError("project root not found; pass --root with the project's checkout")
        files = []
        for f in found.compose_files:
            try:
                files.append(str(Path(f).resolve().relative_to(root)))
            except ValueError:
                files = []
                break
        secrets_dir = ".secrets" if (root / ".secrets").is_dir() else None
        profile_env, controls, notes = build(
            found,
            name=args.name or args.project,
            project_root=relative_root(root, args.out),
            compose_files=files,
            secrets_dir=secrets_dir,
            is_git=(root / ".git").exists(),
            url=args.url,
            probe_image=args.probe_image,
        )
        written = write_profile(args.out, profile_env, controls, notes, secrets_dir)
    except ScaffoldError as e:
        _p(f"error: {e}")
        return ExitCode.INVALID_SPEC
    for path in written:
        print(path)
    _p(f"{len(controls)} controls for {len(found.services)} service(s) of {args.project!r}")
    for n in notes:
        _p(f"not covered: {n}")
    _p(f"next: review {args.out}/controls/10-baseline.yaml, then blueforge verify --profile {args.out}")
    return ExitCode.OK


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
    p.add_argument("--runs-dir", type=Path, help="default: runs/ in the repository, or in the profile")
    sub = p.add_subparsers(dest="cmd", required=True)
    profile = argparse.ArgumentParser(add_help=False)
    profile.add_argument(
        "--profile", "-p", type=Path, help="profile directory of another Compose project (see blueforge init)"
    )
    sub.add_parser("validate", parents=[profile]).set_defaults(fn=cmd_validate)
    sub.add_parser("list", parents=[profile]).set_defaults(fn=cmd_list)
    i = sub.add_parser("init", help="write a starter profile for a running Compose project")
    i.add_argument("--project", required=True, help="Compose project name (docker compose ls)")
    i.add_argument("--out", type=Path, required=True, help="profile directory to create")
    i.add_argument("--root", type=Path, help="checkout of the project (default: read from the containers)")
    i.add_argument("--name", help="profile name (default: the project name)")
    i.add_argument("--url", help="http(s)://host:port/ of its public listener, to add HTTP and TLS controls")
    i.add_argument("--probe-image", default="busybox:stable", help="image with nc, for reachability probes")
    i.set_defaults(fn=cmd_init)
    v = sub.add_parser("verify", parents=[profile])
    v.add_argument("--environment", "-e", default="local")
    v.add_argument("--control", "-c", action="append", help="run only this control id (repeatable)")
    v.add_argument("--strict", action="store_true", help="treat NOT_TESTED as a failure")
    v.set_defaults(fn=cmd_verify)
    dt = sub.add_parser("detect", parents=[profile], help="evaluate detection rules on recent logs or a file")
    dt.add_argument("--environment", "-e", default="local")
    dt.add_argument("--since", default="15m", help="how far back to read the service logs (15m, 2h, RFC 3339 UTC)")
    dt.add_argument("--input", type=Path, help="read this file of JSON lines instead of the service logs")
    dt.add_argument("--rule", "-r", action="append", help="evaluate only this rule id (repeatable)")
    dt.add_argument("--fail-on-alert", action="store_true", help="exit 1 when any rule fires")
    dt.set_defaults(fn=cmd_detect)
    tt = sub.add_parser("detect-test", parents=[profile], help="replay the recorded events of every rule")
    tt.add_argument("--environment", "-e", default="local")
    tt.add_argument("--strict", action="store_true", help="a rule without both kinds of recording is an error")
    tt.set_defaults(fn=cmd_detect_test)
    ex = sub.add_parser("exercise", parents=[profile], help="run the profile's traffic exercises (loopback only)")
    ex.add_argument("--environment", "-e", default="local")
    ex.add_argument("--only", "-o", action="append", help="run only this exercise id (repeatable)")
    ex.set_defaults(fn=cmd_exercise)
    d = sub.add_parser("drill")
    d.add_argument("--scenario", "-s", required=True, choices=list(SCENARIOS))
    d.add_argument("--environment", "-e", default="local")
    d.add_argument("--strict", action="store_true")
    d.set_defaults(fn=cmd_drill)
    r = sub.add_parser("report", parents=[profile])
    r.add_argument("--run-id", required=True)
    r.set_defaults(fn=cmd_report)
    sub.add_parser("runs", parents=[profile]).set_defaults(fn=cmd_runs)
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
    if args.runs_dir is None:
        args.runs_dir = _spec_root(args) / "runs"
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
