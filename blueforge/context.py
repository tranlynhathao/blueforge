"""Execution context: target environment, repository revision, tool access."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .redact import Redactor

REPO_ROOT = Path(__file__).resolve().parent.parent


class EnvironmentError_(Exception):
    pass


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str

    def to_text(self) -> str:
        return (
            f"$ {' '.join(self.argv)}\n# exit {self.returncode}\n"
            f"--- stdout ---\n{self.stdout}\n--- stderr ---\n{self.stderr}\n"
        )


@dataclass
class RunContext:
    env_name: str
    env: dict[str, Any]
    repo_root: Path
    redactor: Redactor
    secrets: dict[str, str] = field(default_factory=dict)
    command_log: list[CommandResult] = field(default_factory=list)

    @property
    def kind(self) -> str:
        return self.env["kind"]

    def run(
        self,
        argv: list[str],
        timeout: float = 60,
        check_tool: bool = True,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> CommandResult:
        """Run a fixed argv (never a shell string). Check implementations build
        argv from validated parameters only. env adds fixed variables to the
        inherited environment; cwd is relative to the repository root."""
        if check_tool and shutil.which(argv[0]) is None:
            from .model import CheckPrerequisiteMissing

            raise CheckPrerequisiteMissing(f"tool not installed: {argv[0]}")
        workdir = self.repo_root / cwd if cwd else self.repo_root
        full_env = {**os.environ, **env} if env else None
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=workdir, env=full_env)
        res = CommandResult(argv, proc.returncode, proc.stdout, proc.stderr)
        self.command_log.append(res)
        return res

    def token(self, actor: str) -> str:
        key = f"token_{actor}"
        if key not in self.secrets:
            from .model import CheckPrerequisiteMissing

            raise CheckPrerequisiteMissing(f"no local token for actor {actor!r}")
        return self.secrets[key]


# local: Docker Compose stack on the developer machine.
# linux-lab: isolated Amazon Linux container for the Ansible baseline.
# aws: the deployed lab account.
ENV_KINDS = frozenset({"local", "linux-lab", "aws"})


def load_environment(name: str, repo_root: Path = REPO_ROOT) -> RunContext:
    path = repo_root / "environments" / f"{name}.yaml"
    if not path.is_file():
        raise EnvironmentError_(f"unknown environment {name!r} ({path} not found)")
    env = yaml.safe_load(path.read_text())
    if not isinstance(env, dict) or env.get("kind") not in ENV_KINDS:
        raise EnvironmentError_(f"{path}: 'kind' must be one of {sorted(ENV_KINDS)}")
    redactor = Redactor()
    redactor.add_path(str(repo_root.resolve()), "<repo>")
    redactor.add_path(str(Path.home()), "~")
    secrets: dict[str, str] = {}
    sdir = env.get("secrets_dir")
    if sdir:
        d = (repo_root / sdir).resolve()
        if d.is_dir():
            for f in sorted(d.iterdir()):
                if f.is_file() and f.name.startswith(("token_", "db_")):
                    value = f.read_text().strip()
                    secrets[f.name] = value
                    redactor.add(f.name, value)
            key = d / "tls.key"
            if key.is_file():
                redactor.add("tls_key", key.read_text().strip())
    return RunContext(env_name=name, env=env, repo_root=repo_root, redactor=redactor, secrets=secrets)


def source_revision(repo_root: Path) -> dict[str, Any]:
    def git(*args: str) -> str:
        try:
            p = subprocess.run(["git", *args], capture_output=True, text=True, cwd=repo_root, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return p.stdout.strip() if p.returncode == 0 else ""

    commit = git("rev-parse", "HEAD")
    dirty = git("status", "--porcelain", "--untracked-files=no")
    return {
        "commit": commit or None,
        "dirty": bool(dirty),
        "dirty_files": dirty.splitlines()[:50],
        "branch": git("rev-parse", "--abbrev-ref", "HEAD") or None,
    }


def tool_versions() -> dict[str, str | None]:
    probes = {
        "docker": ["docker", "version", "--format", "{{.Server.Version}}"],
        "nmap": ["nmap", "--version"],
        "trivy": ["trivy", "--version"],
        "gitleaks": ["gitleaks", "version"],
        "openssl": ["openssl", "version"],
        "terraform": ["terraform", "version", "-json"],
        "prowler": ["prowler", "--version"],
    }
    out: dict[str, str | None] = {}
    for name, argv in probes.items():
        if shutil.which(argv[0]) is None:
            out[name] = None
            continue
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            out[name] = None
            continue
        text = (p.stdout or p.stderr).strip()
        if name == "terraform":
            try:
                text = json.loads(text)["terraform_version"]
            except (ValueError, KeyError):
                pass
        out[name] = text.splitlines()[0][:120] if text else None
    return out


def host_platform() -> dict[str, str]:
    # Deliberately no hostname or user name: run metadata is publishable.
    return {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()}
