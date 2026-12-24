"""Secrets, vulnerability and drift checks (Gitleaks, Trivy, Compose hashes)."""

from __future__ import annotations

import datetime as dt
import json
import re
import tempfile
from pathlib import Path
from typing import Any

import yaml

from .. import docker
from ..model import CheckOutcome, CheckPrerequisiteMissing
from ..spec import ParamSpec, SpecError
from . import REPO_PATH, Check, register, require_match

_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9./:@_-]{0,200}$")


@register
class GitleaksScan(Check):
    """Scan the full Git history and the current working tree (including
    untracked files that are not ignored). An empty history is NOT_TESTED,
    never a vacuous PASS."""

    type = "gitleaks_scan"
    params = ParamSpec(optional={"config": str})

    def validate_values(self, where, params):
        if "config" in params:
            require_match(where, REPO_PATH, params["config"], "config path")

    def _scan(self, ctx, mode: str, report: Path, config: Path | None) -> tuple[list[dict[str, Any]], Any]:
        argv = [
            "gitleaks",
            mode,
            "--no-banner",
            "--redact",
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--exit-code",
            "3",
        ]
        if config:
            argv += ["--config", str(config)]
        res = ctx.run([*argv, str(ctx.repo_root)], timeout=300)
        if res.returncode not in (0, 3):
            raise RuntimeError(f"gitleaks {mode} failed: {res.stderr.strip()[:200]}")
        findings = json.loads(report.read_text() or "[]") if report.exists() else []
        report.unlink(missing_ok=True)
        return findings, res

    @staticmethod
    def _config(ctx, named: str | None) -> Path | None:
        """A named config must exist. Without one: the profile's gitleaks.toml,
        then the project's .gitleaks.toml, then the scanner's default rules."""
        if named:
            path = ctx.repo_root / named
            if not path.is_file():
                raise RuntimeError(f"gitleaks config {named} not found")
            return path
        candidates = [ctx.repo_root / ".gitleaks.toml"]
        if ctx.profile_dir:
            candidates.insert(0, ctx.profile_dir / "gitleaks.toml")
        return next((c for c in candidates if c.is_file()), None)

    def run(self, ctx, control, store):
        out = CheckOutcome()
        if not (ctx.repo_root / ".git").exists():
            raise CheckPrerequisiteMissing("not a git repository")
        count = ctx.run(["git", "rev-list", "--count", "--all"])
        commits = int(count.stdout.strip() or 0) if count.returncode == 0 else 0
        if commits == 0:
            raise CheckPrerequisiteMissing("repository has no commits; history scan would be vacuous")
        config = self._config(ctx, control.params.get("config"))
        # The report is written outside the scanned tree: a run never leaves a
        # file in the project it audits.
        with tempfile.TemporaryDirectory(prefix="blueforge-gitleaks-") as tmpdir:
            tmp = Path(tmpdir) / "report.json"
            hist, res_h = self._scan(ctx, "git", tmp, config)
            tree, res_t = self._scan(ctx, "dir", tmp, config)

        def brief(fs):
            return [
                {"rule": f.get("RuleID"), "file": f.get("File"), "commit": (f.get("Commit") or "")[:12]} for f in fs
            ]

        out.observe(f"no secrets in git history ({commits} commits)", not hist, 0, brief(hist))
        out.observe("no secrets in working tree", not tree, 0, brief(tree))
        out.summary = f"{commits} commits and working tree scanned; {len(hist) + len(tree)} finding(s)"
        out.evidence.append(store.write(control.id, "gitleaks.txt", res_h.to_text() + "\n" + res_t.to_text()))
        out.evidence.append(store.write(control.id, "gitleaks-findings.json", {"history": hist, "tree": tree}))
        return out


@register
class TrackedSensitiveFiles(Check):
    """Secrets and state that must never be committed are not tracked."""

    type = "no_tracked_sensitive_files"
    params = ParamSpec(required={"forbidden_patterns": list})

    def validate_values(self, where, params):
        for p in params["forbidden_patterns"]:
            re.compile(p)

    def run(self, ctx, control, store):
        out = CheckOutcome()
        res = ctx.run(["git", "ls-files", "-z"])
        files = [f for f in res.stdout.split("\0") if f]
        if res.returncode != 0:
            raise CheckPrerequisiteMissing("git ls-files failed")
        for pattern in control.params["forbidden_patterns"]:
            hits = [f for f in files if re.search(pattern, f)]
            out.observe(f"no tracked file matches {pattern}", not hits, [], hits)
        ignored = ctx.run(["git", "check-ignore", "-v", ".secrets/x", "runs/x", "infra/terraform/terraform.tfstate"])
        out.evidence.append(
            store.write(
                control.id,
                "tracked-files.txt",
                f"{len(files)} tracked files\n\n" + "\n".join(files) + "\n\n# ignore rules\n" + ignored.stdout,
            )
        )
        return out


def load_exceptions(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    doc = yaml.safe_load(path.read_text()) or {}
    out = {}
    today = dt.date.today()
    for e in doc.get("exceptions", []):
        expires = dt.date.fromisoformat(str(e["expires"]))
        if expires >= today:
            out[e["id"]] = e
    return out


def summarize_trivy(report: dict[str, Any], exceptions: dict[str, dict[str, Any]]) -> dict[str, Any]:
    vulns = []
    for result in report.get("Results", []) or []:
        for v in result.get("Vulnerabilities", []) or []:
            vulns.append(
                {
                    "id": v.get("VulnerabilityID"),
                    "pkg": v.get("PkgName"),
                    "installed": v.get("InstalledVersion"),
                    "fixed": v.get("FixedVersion") or None,
                    "severity": v.get("Severity"),
                    "target": result.get("Target"),
                    "status": v.get("Status"),
                    "excepted": v.get("VulnerabilityID") in exceptions,
                }
            )
    counts = {s: sum(1 for v in vulns if v["severity"] == s) for s in _SEVERITIES}
    return {"counts": counts, "vulnerabilities": vulns}


@register
class TrivyImage(Check):
    """Fail on fixable vulnerabilities at or above a severity unless a dated,
    justified exception exists. Unfixed ones are reported, not hidden."""

    type = "trivy_image"
    params = ParamSpec(required={"images": list, "fail_on": list}, optional={"exceptions_file": str})

    def validate_values(self, where, params):
        for i in params["images"]:
            require_match(where, _IMAGE, i, "image")
        if not set(params["fail_on"]) <= set(_SEVERITIES):
            raise SpecError(f"{where}: fail_on must be subset of {_SEVERITIES}")
        if "exceptions_file" in params:
            require_match(where, REPO_PATH, params["exceptions_file"], "path")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        exc = load_exceptions(ctx.repo_root / control.params.get("exceptions_file", "security/vuln-exceptions.yaml"))
        fail_on = set(control.params["fail_on"])
        summary_all = {}
        for image in control.params["images"]:
            res = ctx.run(
                ["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln", "--image-src", "docker", image],
                timeout=600,
            )
            if res.returncode != 0:
                raise RuntimeError(f"trivy failed for {image}: {res.stderr.strip()[:300]}")
            report = json.loads(res.stdout)
            s = summarize_trivy(report, exc)
            blocking = [
                v for v in s["vulnerabilities"] if v["severity"] in fail_on and v["fixed"] and not v["excepted"]
            ]
            unfixed = [v for v in s["vulnerabilities"] if v["severity"] in fail_on and not v["fixed"]]
            out.observe(
                f"{image}: no fixable {sorted(fail_on)} vulnerabilities",
                not blocking,
                0,
                [f"{v['id']} {v['pkg']} -> {v['fixed']}" for v in blocking],
            )
            if unfixed:
                out.observe(
                    f"{image}: unfixed {sorted(fail_on)} vulnerabilities tracked",
                    True,
                    "reported",
                    [f"{v['id']} {v['pkg']}" for v in unfixed],
                    note="no upstream fix; see findings register",
                )
            meta = report.get("Metadata", {})
            summary_all[image] = {
                "counts": s["counts"],
                "os": meta.get("OS"),
                "image_id": meta.get("ImageID"),
                "repo_digests": meta.get("RepoDigests"),
                "blocking": blocking,
                "unfixed_at_threshold": unfixed,
            }
            out.evidence.append(store.write(control.id, f"trivy-{re.sub(r'[^A-Za-z0-9.-]', '_', image)}.json", s))
        out.evidence.append(store.write(control.id, "summary.json", summary_all))
        return out


@register
class TrivyConfig(Check):
    """Misconfiguration scan of Dockerfiles and Terraform."""

    type = "trivy_config"
    params = ParamSpec(required={"paths": list, "fail_on": list}, optional={"skip_checks": list})

    def validate_values(self, where, params):
        for p in params["paths"]:
            require_match(where, REPO_PATH, p, "path")
        if not set(params["fail_on"]) <= set(_SEVERITIES):
            raise SpecError(f"{where}: fail_on must be subset of {_SEVERITIES}")
        for c in params.get("skip_checks", []):
            if not isinstance(c, dict) or not {"id", "reason"} <= set(c):
                raise SpecError(f"{where}: skip_checks entries need id and reason")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        skips = {c["id"]: c["reason"] for c in control.params.get("skip_checks", [])}
        fail_on = set(control.params["fail_on"])
        rows = []
        for path in control.params["paths"]:
            if not (ctx.repo_root / path).is_dir():
                raise RuntimeError(f"scan target {path} does not exist in this checkout")
            res = ctx.run(["trivy", "config", "--quiet", "--format", "json", path], timeout=300)
            if res.returncode != 0:
                raise RuntimeError(f"trivy config failed for {path}: {res.stderr.strip()[:300]}")
            for r in json.loads(res.stdout).get("Results", []) or []:
                for m in r.get("Misconfigurations", []) or []:
                    if m.get("Status") != "FAIL":
                        continue
                    rows.append(
                        {
                            "path": path,
                            "target": r.get("Target"),
                            "id": m.get("ID"),
                            "title": m.get("Title"),
                            "severity": m.get("Severity"),
                            "skipped_reason": skips.get(m.get("ID")),
                        }
                    )
        blocking = [x for x in rows if x["severity"] in fail_on and not x["skipped_reason"]]
        out.observe(
            f"no {sorted(fail_on)} misconfigurations", not blocking, 0, [f"{x['id']} {x['target']}" for x in blocking]
        )
        out.evidence.append(store.write(control.id, "trivy-config.json", rows))
        return out


@register
class ComposeDrift(Check):
    """Running containers match the committed Compose definition: Compose
    stores a config hash per service; recompute it and compare."""

    type = "compose_drift"
    env_kinds = frozenset({"local", "aws"})
    params = ParamSpec(required={"services": list})

    def run(self, ctx, control, store):
        out = CheckOutcome()
        proj = docker.project(ctx)
        files = ctx.env.get("compose_files", ["compose.yaml"])
        argv = ["docker", "compose", "-p", proj]
        for f in files:
            argv += ["-f", f]
        res = ctx.run([*argv, "config", "--hash", "*"])
        if res.returncode != 0:
            raise RuntimeError(f"compose config failed: {res.stderr.strip()[:200]}")
        expected = dict(line.split(maxsplit=1) for line in res.stdout.strip().splitlines() if line.strip())
        running = docker.containers(ctx)
        observed = {}
        for svc in control.params["services"]:
            label = running.get(svc, {}).get("Config", {}).get("Labels", {}).get("com.docker.compose.config-hash")
            observed[svc] = {"expected": expected.get(svc), "running": label}
            out.observe(
                f"{svc}: running config matches definition",
                label is not None and label == expected.get(svc),
                expected.get(svc),
                label,
            )
        out.evidence.append(store.write(control.id, "config-hashes.json", observed))
        return out
