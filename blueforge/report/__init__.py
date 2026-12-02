"""HTML report generation from a recorded run. The report reads only the run
directory; it never re-executes checks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from ..evidence import load_run, verify_run

_env = Environment(
    loader=PackageLoader("blueforge.report", "templates"),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _tojson(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, default=str) if not isinstance(v, str) else v


_env.filters["j"] = _tojson


def render(runs_dir: Path, run_id: str) -> tuple[Path, list[str]]:
    run, results, _ = load_run(runs_dir, run_id)
    problems = verify_run(runs_dir, run_id)
    drill = None
    drill_path = runs_dir / run_id / "drill.json"
    if drill_path.is_file():
        drill = json.loads(drill_path.read_text())
    html = _env.get_template("report.html.j2").render(run=run, results=results, problems=problems, drill=drill)
    out = runs_dir / run_id / "report.html"
    out.write_text(html, encoding="utf-8")
    return out, problems
