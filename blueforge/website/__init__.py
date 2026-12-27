"""Static evidence website.

The site is generated only from committed material: evidence/index.json and
the run directories it lists, controls/, detections/, runbooks/, docs/ and
the workflow files. Nothing is executed and no cloud API is called.

The build refuses to produce a site when
  - any published run fails its integrity check (manifest and hashes),
  - index.json and the run directories disagree,
  - a document references a run ID, control ID or commit that does not exist,
  - a document links to a repository path that does not exist.

Results are shown per environment. They are never combined into a single
percentage, because a local PASS and a cloud PASS are different claims.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape
from markdown_it import MarkdownIt
from markupsafe import Markup

from .. import commit_map
from ..evidence import load_run
from ..publish import verify_published

# Raw evidence is published only in formats a browser shows as data. Anything
# else (nmap XML, which can carry a stylesheet instruction; any HTML or SVG an
# imported run might contain) is served with ".txt" appended.
INERT_SUFFIXES = {".json", ".jsonl", ".txt"}
REPO_URL = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CI_RUN_URL = re.compile(r"^(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/actions/runs/\d+(/attempts/\d+)?$")
FULL_SHA = re.compile(r"[0-9a-f]{40}")
# "oidc-claims" is a cloud-verify run with claims_only=true: no AWS call, shown apart
CI_WORKFLOWS = {"ci", "cloud-verify", "oidc-claims"}


def served(path: str) -> str:
    return path if PurePosixPath(path).suffix in INERT_SUFFIXES else path + ".txt"


RUN_ID = re.compile(r"\b\d{8}T\d{6}Z-[a-z]+(?:-[a-z0-9-]+)?-[0-9a-f]{6}\b")
ENVIRONMENTS = (
    ("local", "Local (Docker Compose)"),
    ("linux-lab", "Linux lab (AL2023 container)"),
    ("aws", "AWS lab (EC2)"),
)
STATUS_MARK = {"PASS": "✓", "FAIL": "✕", "ERROR": "!", "NOT_TESTED": "○", "NOT_APPLICABLE": "–"}


class SiteError(Exception):
    def __init__(self, problems: list[str]):
        super().__init__(f"{len(problems)} problem(s); first: {problems[0]}")
        self.problems = problems


@dataclass
class Doc:
    slug: str
    title: str
    sources: list[str]
    group: str
    intro: str = ""
    sections: list[dict[str, Any]] = field(default_factory=list)


# Pages rendered from Markdown. Order is navigation order within a group.
DOCS = [
    Doc("architecture", "Architecture and threat model", ["docs/ARCHITECTURE.md"], "System"),
    Doc("workload-contract", "Workload contract", ["docs/WORKLOAD_CONTRACT.md"], "System"),
    Doc("linux-baseline", "Linux host baseline", ["docs/LINUX_BASELINE.md"], "Controls"),
    Doc("waf-tuning", "WAF tuning case", ["docs/WAF_TUNING.md"], "Cases"),
    Doc("findings", "Findings and exceptions", ["docs/FINDINGS.md", "docs/EXCEPTIONS.md"], "Cases"),
    Doc("runbooks", "Runbooks", [], "Operations"),  # sources filled from runbooks/
    Doc("cloud", "Cloud assessment and deployment plan", ["docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md"], "Cloud"),
    Doc("owner-actions", "Owner actions and approvals", ["docs/OWNER_ACTIONS.md"], "Cloud"),
    Doc("acceptance", "Final acceptance", ["docs/FINAL_ACCEPTANCE.md"], "Results"),
    Doc("reviews", "Independent review findings", ["docs/REVIEW_FINDINGS.md"], "Results"),
    Doc("demo", "Demo script", ["docs/DEMO.md"], "Process"),
]


class Builder:
    def __init__(self, repo_root: Path, repo_url: str | None = None):
        self.root = repo_root
        self.repo_url = repo_url.rstrip("/") if repo_url else None
        if self.repo_url and not REPO_URL.match(self.repo_url):
            raise ValueError("--repo-url must look like https://github.com/OWNER/REPO")
        self.problems: list[str] = []
        self.md = MarkdownIt("commonmark", {"html": False, "linkify": False, "typographer": False}).enable(
            ["table", "strikethrough"]
        )
        self.env = Environment(
            loader=PackageLoader("blueforge.website", "templates"),
            autoescape=select_autoescape(["html", "j2"]),
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.env.filters["status"] = status_html
        self.env.filters["short"] = lambda c: (c or "")[:7]
        # a run recorded before the history rewrite: the commit with the same tree now
        self.env.filters["current_commit"] = lambda c: commit_map.resolve(self.root, c or "")[0] or (c or "")
        self.env.filters["pretty"] = lambda v: json.dumps(v, indent=2, ensure_ascii=False, sort_keys=True)
        self.env.filters["compact"] = compact
        self.env.filters["served"] = served

    # ------------------------------------------------------------------ data
    def load(self) -> None:
        from ..detect import load_rules  # noqa: F401  (validates threshold rules)
        from ..runner import load_all

        self.problems += verify_published(self.root)
        index = json.loads((self.root / "evidence/index.json").read_text())
        self.index = index["runs"]
        self.run_ids = {r["run_id"] for r in self.index}
        self.runs: dict[str, dict[str, Any]] = {}
        runs_dir = self.root / "evidence/runs"
        for entry in self.index:
            rid = entry["run_id"]
            if not (runs_dir / rid).is_dir():
                continue
            run, results, manifest = load_run(runs_dir, rid)
            drill_path = runs_dir / rid / "drill.json"
            self.runs[rid] = {
                "entry": entry,
                "run": run,
                "results": results,
                "manifest": manifest,
                "drill": normalize_drill(json.loads(drill_path.read_text())) if drill_path.is_file() else None,
            }
            self.runs[rid]["timeline"] = relative_timeline(self.runs[rid]["drill"])
            if run["source"]["commit"] != entry["commit"]:
                self.problems.append(f"{rid}: index commit differs from run.json")
        self.controls = load_all(self.root)
        self.control_ids = {c.id for c in self.controls}
        self.control_prefixes = sorted({c.id.split("-")[0] for c in self.controls})
        self.detections = [yaml.safe_load(p.read_text()) for p in sorted((self.root / "detections").glob("DET-*.yaml"))]
        self.head = git(self.root, "rev-parse", "HEAD") or "unknown"

    # ------------------------------------------------------------- matrices
    def latest_verify(self, env_kind: str) -> dict[str, Any] | None:
        runs = [
            r for r in self.runs.values() if r["run"]["kind"] == "verify" and r["run"]["environment_kind"] == env_kind
        ]
        return max(runs, key=lambda r: r["run"]["run_id"]) if runs else None

    def matrix(self) -> list[dict[str, Any]]:
        """Each control's status in the most recent published verify run of
        each environment that evaluated it (status other than NOT_APPLICABLE)."""
        by_env: dict[str, dict[str, tuple[str, dict[str, Any]]]] = {e: {} for e, _ in ENVIRONMENTS}
        for rid in sorted(self.runs):
            r = self.runs[rid]
            if r["run"]["kind"] != "verify":
                continue
            env = r["run"]["environment_kind"]
            for res in r["results"]["results"]:
                if res["status"] != "NOT_APPLICABLE":
                    by_env.setdefault(env, {})[res["control_id"]] = (rid, res)
        rows = []
        for c in self.controls:
            cells = []
            for env, _ in ENVIRONMENTS:
                if env not in c.environments:
                    cells.append({"state": "out-of-scope"})
                elif c.id in by_env[env]:
                    rid, res = by_env[env][c.id]
                    cells.append({"state": "run", "status": res["status"], "run_id": rid, "summary": res["summary"]})
                else:
                    cells.append({"state": "never", "status": "NOT_TESTED"})
            rows.append({"control": c, "cells": cells})
        return rows

    def env_summary(self, matrix: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for i, (env, label) in enumerate(ENVIRONMENTS):
            scoped = [row for row in matrix if row["cells"][i]["state"] != "out-of-scope"]
            counts: dict[str, int] = {}
            for row in scoped:
                st = row["cells"][i]["status"]
                counts[st] = counts.get(st, 0) + 1
            latest = self.latest_verify(env)
            out.append(
                {
                    "env": env,
                    "label": label,
                    "defined": len(scoped),
                    "counts": counts,
                    "latest": latest["run"] if latest else None,
                }
            )
        return out

    # ------------------------------------------------------------- markdown
    def render_md(self, text: str, source: str, page_of: dict[str, str], depth: int = 0) -> Markup:
        self.check_references(text, source)
        html = self.md.render(text)
        base = PurePosixPath(source).parent
        prefix = "../" * depth

        def link(m: re.Match[str]) -> str:
            href, label = m.group(1), m.group(2)
            if re.match(r"^(https?:|mailto:|#)", href):
                return m.group(0)
            path, _, frag = href.partition("#")
            target = normpath(base / path)
            if not (self.root / target).exists():
                self.problems.append(f"{source}: link to missing path {href}")
                return label
            if target in page_of:
                return f'<a href="{prefix}{page_of[target]}{"#" + frag if frag else ""}">{label}</a>'
            if self.repo_url:
                return f'<a href="{self.repo_url}/blob/{self.head}/{target}">{label}</a>'
            return f'<span class="repo-path" title="repository path {target}">{label}</span>'

        html = re.sub(r'<a href="([^"]+)">(.*?)</a>', link, html, flags=re.S)
        html = RUN_ID.sub(lambda m: f'<a href="{prefix}runs/{m.group(0)}.html">{m.group(0)}</a>', html)
        if self.control_prefixes:
            alternatives = "|".join(self.control_prefixes)
            ctl = re.compile(rf"(?<![\w/#-])((?:{alternatives})-\d{{3}})(?![\w-])")
            html = ctl.sub(
                lambda m: (
                    f'<a href="{prefix}controls.html#{m.group(1)}">{m.group(1)}</a>'
                    if m.group(1) in self.control_ids
                    else m.group(1)
                ),
                html,
            )
        # Tables and code blocks can scroll sideways; keyboard users must be able
        # to reach them (axe rule scrollable-region-focusable).
        html = html.replace("<table>", '<div class="table-wrap" tabindex="0"><table>')
        html = html.replace("</table>", "</table></div>")
        html = html.replace("<pre>", '<pre tabindex="0">')
        # Safe: markdown-it runs with html=False, so raw HTML in a document is
        # escaped; the substitutions above insert only IDs matched by fixed
        # patterns, paths that exist in the repository and the configured URL.
        return Markup(html)  # noqa: S704

    def check_references(self, text: str, source: str) -> None:
        for rid in set(RUN_ID.findall(text)):
            if rid not in self.run_ids:
                self.problems.append(f"{source}: references unpublished run {rid}")
        if self.control_prefixes:
            alternatives = "|".join(self.control_prefixes)
            pat = re.compile(rf"(?<![\w-])((?:{alternatives})-\d{{3}})(?![\w-])")
            for cid in set(pat.findall(text)):
                if cid not in self.control_ids:
                    self.problems.append(f"{source}: references unknown control {cid}")
        for sha in set(re.findall(r"`([0-9a-f]{7,12})`", text)):
            if not commit_map.resolve(self.root, sha)[0]:
                self.problems.append(f"{source}: references unknown commit {sha}")

    def readme_section(self, heading: str) -> str:
        text = (self.root / "README.md").read_text()
        m = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", text, flags=re.S | re.M)
        if not m:
            self.problems.append(f"README.md: section '{heading}' not found")
            return ""
        return m.group(1)

    # ---------------------------------------------------------------- build
    def build(self, out: Path) -> Path:
        self.load()
        runbooks = sorted(str(p.relative_to(self.root)) for p in (self.root / "runbooks").glob("RB-*.md"))
        docs = [Doc(**{**d.__dict__, "sources": runbooks if d.slug == "runbooks" else d.sources}) for d in DOCS]
        page_of = {src: f"{d.slug}.html" for d in docs for src in d.sources}
        page_of["README.md"] = "index.html"
        for d in docs:
            for src in d.sources:
                html = self.render_md((self.root / src).read_text(), src, page_of)
                if len(d.sources) > 1:  # the page gets its own h1; demote each document's headings
                    demoted = re.sub(r"<(/?)h([1-5])\b", lambda m: f"<{m.group(1)}h{int(m.group(2)) + 1}", html)
                    html = Markup(demoted)  # noqa: S704 - same trusted render_md output, tags renamed
                d.sections.append({"source": src, "html": html})

        matrix = self.matrix()
        summary = self.env_summary(matrix)
        drills = self.drill_groups()
        workflows = self.workflows()
        ci_runs = self.ci_runs()
        repro = self.render_md(self.readme_section("Quick start (local)"), "README.md", page_of)
        limitations = self.render_md(self.readme_section("Limitations"), "README.md", page_of)
        fresh = [r for r in self.index if "fresh clone" in (r.get("label") or "").lower()]

        if self.problems:
            raise SiteError(self.problems)

        if out.exists():
            shutil.rmtree(out)
        (out / "runs").mkdir(parents=True)
        shutil.copy(Path(__file__).parent / "static/site.css", out / "site.css")
        nav = self.nav(docs)
        common = {
            "nav": nav,
            "head": self.head,
            "built": dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC"),
            "run_count": len(self.index),
            "repo_url": self.repo_url,
            "MARK": STATUS_MARK,
        }

        def page(name: str, template: str, depth: int = 0, **ctx: Any) -> None:
            html = self.env.get_template(template).render(root="../" * depth, page=name, **common, **ctx)
            (out / name).write_text(html, encoding="utf-8")

        page(
            "index.html",
            "overview.html.j2",
            title="Overview",
            summary=summary,
            drills=drills,
            ci_runs=ci_runs,
            env_labels=dict(ENVIRONMENTS),
        )
        page(
            "controls.html",
            "controls.html.j2",
            title="Control matrix",
            matrix=matrix,
            envs=ENVIRONMENTS,
            summary=summary,
        )
        page("runs.html", "runs.html.j2", title="Evidence runs", index=list(reversed(self.index)))
        page(
            "drills.html",
            "drills.html.j2",
            title="Detection drills",
            drills=drills,
            detections=self.detections,
            page_of=page_of,
        )
        page("ci.html", "ci.html.j2", title="Continuous integration", workflows=workflows, ci_runs=ci_runs)
        page(
            "reproducibility.html",
            "prose.html.j2",
            title="Reproducibility",
            body=repro,
            extra_runs=fresh,
            sources=["README.md"],
        )
        page(
            "limitations.html",
            "limitations.html.j2",
            title="Limitations",
            body=limitations,
            drills=drills,
            summary=summary,
        )
        for d in docs:
            extra = {}
            if d.slug == "cloud":
                aws = [row for row in matrix if row["cells"][2]["state"] != "out-of-scope"]
                extra = {"aws_rows": aws, "aws_verified": any(row["cells"][2]["state"] == "run" for row in aws)}
            page(f"{d.slug}.html", "doc.html.j2", title=d.title, doc=d, **extra)
        for rid, r in self.runs.items():
            src = self.root / "evidence/runs" / rid
            dest = out / "runs" / rid
            shutil.copytree(src, dest, ignore=shutil.ignore_patterns("report.html"))
            for f in sorted(dest.rglob("*")):
                if f.is_file() and f.suffix not in INERT_SUFFIXES:
                    target = f.with_name(f.name + ".txt")
                    if target.exists():
                        raise ValueError(f"run {rid}: {f.name} and {target.name} would be served as one file")
                    f.rename(target)
            page(
                f"runs/{rid}.html",
                "run.html.j2",
                depth=1,
                title=f"Run {rid}",
                r=r,
                controls={c.id: c for c in self.controls},
            )
        return out

    def nav(self, docs: list[Doc]) -> list[tuple[str, list[tuple[str, str]]]]:
        groups: dict[str, list[tuple[str, str]]] = {
            "Results": [
                ("index.html", "Overview"),
                ("controls.html", "Control matrix"),
                ("runs.html", "Evidence runs"),
            ],
            "System": [],
            "Controls": [],
            "Cases": [],
            "Operations": [("drills.html", "Detection drills")],
            "Cloud": [],
            "Process": [
                ("ci.html", "CI"),
                ("reproducibility.html", "Reproducibility"),
                ("limitations.html", "Limitations"),
            ],
        }
        for d in docs:
            groups[d.group].append((f"{d.slug}.html", d.title))
        return [(g, items) for g, items in groups.items() if items]

    def drill_groups(self) -> list[dict[str, Any]]:
        out = []
        names = {
            "waf": "Drill A: WAF block",
            "authz": "Drill B: authorization-denial burst",
            "cloud-change": "Drill C: security group change (AWS)",
            "baseline": "Linux baseline apply",
        }
        for scen, name in names.items():
            runs = sorted(
                (r for r in self.runs.values() if r["run"]["kind"] == "drill" and r["entry"].get("scenario") == scen),
                key=lambda r: r["run"]["run_id"],
            )
            latest = runs[-1] if runs else None
            out.append({"scenario": scen, "name": name, "runs": runs, "latest": latest})
        return out

    def workflows(self) -> list[dict[str, Any]]:
        out = []
        for p in sorted((self.root / ".github/workflows").glob("*.yml")):
            doc = yaml.safe_load(p.read_text())
            triggers = doc.get(True) or doc.get("on")  # PyYAML reads the key `on` as True
            jobs = []
            for jid, job in (doc.get("jobs") or {}).items():
                jobs.append(
                    {
                        "id": jid,
                        "name": job.get("name", jid),
                        "permissions": job.get("permissions"),
                        "environment": job.get("environment"),
                        "steps": [
                            s.get("name") or s.get("uses", "").split("@")[0] or s.get("run", "").split("\n")[0]
                            for s in job.get("steps", [])
                        ],
                    }
                )
            out.append(
                {
                    "file": str(p.relative_to(self.root)),
                    "name": doc.get("name"),
                    "triggers": sorted(triggers) if isinstance(triggers, dict) else triggers,
                    "permissions": doc.get("permissions"),
                    "jobs": jobs,
                    "pinned": all(
                        re.search(r"@[0-9a-f]{40}\b", s.get("uses", ""))
                        for j in (doc.get("jobs") or {}).values()
                        for s in j.get("steps", [])
                        if s.get("uses")
                    ),
                }
            )
        return out

    def ci_runs(self) -> list[dict[str, Any]]:
        """CI runs recorded by hand in evidence/ci-runs.json after they really
        ran on GitHub (URL, commit, conclusion). Absent file: none recorded."""
        p = self.root / "evidence/ci-runs.json"
        if not p.is_file():
            return []
        runs = json.loads(p.read_text())
        for r in runs:
            m = CI_RUN_URL.match(str(r.get("url", "")))
            if not m:
                self.problems.append(f"evidence/ci-runs.json: not a GitHub Actions run URL: {r.get('url')!r}")
            elif self.repo_url and m.group(1) != self.repo_url:
                self.problems.append(f"evidence/ci-runs.json: run from another repository: {r.get('url')}")
            if r.get("workflow") not in CI_WORKFLOWS:
                self.problems.append(f"evidence/ci-runs.json: unknown workflow {r.get('workflow')!r}")
            if r.get("conclusion") not in {"success", "failure", "cancelled"}:
                self.problems.append(f"evidence/ci-runs.json: invalid conclusion {r.get('conclusion')!r}")
            commit = str(r.get("commit", ""))
            if "pull_request" in r:
                # the head of a pull request that was never merged is not in
                # this history, and its branch goes away with the pull request
                number = r["pull_request"]
                if isinstance(number, bool) or not isinstance(number, int) or number < 1:
                    self.problems.append(f"evidence/ci-runs.json: invalid pull_request {number!r}")
                if not FULL_SHA.fullmatch(commit):
                    self.problems.append(f"evidence/ci-runs.json: not a full commit id: {commit!r}")
            elif not git(self.root, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}"):
                self.problems.append(f"evidence/ci-runs.json: unknown commit {r.get('commit')}")
        return runs


def build_site(repo_root: Path, out: Path, repo_url: str | None = None) -> Path:
    return Builder(repo_root, repo_url).build(out)


# ------------------------------------------------------------------ helpers
def git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], cwd=root, capture_output=True, text=True, timeout=10, check=False
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def normpath(p: PurePosixPath) -> str:
    parts: list[str] = []
    for part in p.parts:
        if part == "..":
            if parts:
                parts.pop()
        elif part != ".":
            parts.append(part)
    return "/".join(parts)


DRILL_KEYS = {"scenario", "status", "summary", "timeline", "objective", "measurements", "limitations"}


def normalize_drill(d: dict[str, Any]) -> dict[str, Any]:
    """View of a drill record with every field the templates use. Records
    from scenarios that put their figures at the top level (the baseline
    drill) show those figures as measurements. The file is not modified."""
    extra = {k: v for k, v in d.items() if k not in DRILL_KEYS}
    return {
        **d,
        "objective": d.get("objective") or "",
        "measurements": d.get("measurements") or extra,
        "limitations": d.get("limitations") or [],
    }


def relative_timeline(drill: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not drill or not drill.get("timeline"):
        return []
    t0 = parse_ts(drill["timeline"][0]["at"])
    return [{**ev, "offset_ms": round((parse_ts(ev["at"]) - t0) * 1000)} for ev in drill["timeline"]]


def parse_ts(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def status_html(status: str) -> Markup:
    """Status from a run record. Unknown values are escaped and shown as-is,
    never trusted as markup or as a class name."""
    known = status if status in STATUS_MARK else "UNKNOWN"
    return Markup('<span class="st st-{}"><span class="st-mark" aria-hidden="true">{}</span>{}</span>').format(
        known, STATUS_MARK.get(status, "?"), str(status).replace("_", " ")
    )


def compact(v: Any) -> str:
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            return v
    if isinstance(v, dict):
        return ", ".join(f"{k}: {compact(x) if isinstance(x, (dict, list)) else x}" for k, x in v.items())
    if isinstance(v, list):
        return ", ".join(str(x) for x in v) if v else "none"
    return str(v)
