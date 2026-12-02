"""Thin, read-mostly helpers over the Docker CLI for Compose environments."""

from __future__ import annotations

import json
from typing import Any

from .context import RunContext
from .model import CheckPrerequisiteMissing


def project(ctx: RunContext) -> str:
    name = ctx.env.get("compose_project")
    if not name:
        raise CheckPrerequisiteMissing("environment has no compose_project")
    return name


def containers(ctx: RunContext) -> dict[str, dict[str, Any]]:
    """Map Compose service name -> `docker inspect` document for the project."""
    proj = project(ctx)
    res = ctx.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={proj}"])
    if res.returncode != 0:
        raise CheckPrerequisiteMissing(f"docker unavailable: {res.stderr.strip()[:200]}")
    ids = res.stdout.split()
    if not ids:
        raise CheckPrerequisiteMissing(f"no running containers for compose project {proj!r}")
    res = ctx.run(["docker", "inspect", *ids])
    docs = json.loads(res.stdout)
    out: dict[str, dict[str, Any]] = {}
    for d in docs:
        svc = d["Config"]["Labels"].get("com.docker.compose.service")
        if svc:
            out[svc] = d
    return out


def logs(ctx: RunContext, service: str, since: str | None = None) -> str:
    """Return stdout+stderr of a service container (newest instance)."""
    proj = project(ctx)
    argv = ["docker", "compose", "-p", proj, "logs", "--no-color", "--no-log-prefix"]
    if since:
        argv += ["--since", since]
    argv.append(service)
    res = ctx.run(argv, timeout=60)
    if res.returncode != 0:
        raise CheckPrerequisiteMissing(f"cannot read logs for {service}: {res.stderr.strip()[:200]}")
    return res.stdout + res.stderr


def json_lines(text: str) -> list[dict[str, Any]]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out
