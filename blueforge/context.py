"""Execution context: target environment, repository revision, tool access."""

from __future__ import annotations

import json
import os
import platform
import re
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
    # Set for a profile: the audited project is not this repository, and its
    # controls live beside the profile's environment.yaml.
    profile_dir: Path | None = None

    @property
    def spec_root(self) -> Path:
        """Directory that holds ``controls/``: the profile, else the repository."""
        return self.profile_dir or self.repo_root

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
        local: bool = False,
    ) -> CommandResult:
        """Run a fixed argv (never a shell string). Check implementations build
        argv from validated parameters only. env adds fixed variables to the
        inherited environment; cwd is relative to the repository root.

        In an environment with docker.via=ssm, docker commands inspect the
        workload host and run there through SSM, unless local=True: tools the
        operator runs in a container on this machine (Prowler) stay local,
        and their env is never sent to the host."""
        if not local and argv and argv[0] == "docker" and (self.env.get("docker") or {}).get("via") == "ssm":
            if env:
                raise ValueError("refusing to send environment values to the workload host")
            res = self._run_docker_via_ssm(argv, timeout)
            self.command_log.append(res)
            return res
        if check_tool and shutil.which(argv[0]) is None:
            from .model import CheckPrerequisiteMissing

            raise CheckPrerequisiteMissing(f"tool not installed: {argv[0]}")
        workdir = self.repo_root / cwd if cwd else self.repo_root
        full_env = {**os.environ, **env} if env else None
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=workdir, env=full_env)
        res = CommandResult(argv, proc.returncode, proc.stdout, proc.stderr)
        self.command_log.append(res)
        return res

    def _run_docker_via_ssm(self, argv: list[str], timeout: float) -> CommandResult:
        """Run a fixed docker argv on the EC2 workload host through SSM Run
        Command (AWS-RunShellScript). The argv is quoted with shlex.join, so no
        part of it is interpreted by the remote shell. Output goes through the
        lab's transfer bucket because Run Command truncates inline output."""
        import shlex
        import time as _time

        from .checks.aws import client
        from .model import CheckPrerequisiteMissing

        cfg = self.env["docker"]
        instance, bucket = cfg.get("instance_id"), cfg.get("output_bucket")
        if not instance or not bucket:
            raise CheckPrerequisiteMissing(
                "docker.instance_id and docker.output_bucket are required for docker via ssm"
            )
        ssm, s3 = client(self, "ssm"), client(self, "s3")
        try:
            cmd = ssm.send_command(
                InstanceIds=[instance],
                DocumentName="AWS-RunShellScript",
                Parameters={
                    "commands": [shlex.join(argv)],
                    "workingDirectory": [cfg.get("workdir", "/opt/blueforge")],
                    # the host stops the command itself at the deadline
                    "executionTimeout": [str(max(30, int(timeout)))],
                },
                OutputS3BucketName=bucket,
                OutputS3KeyPrefix="ssm-output",
                TimeoutSeconds=max(30, int(timeout)),
            )["Command"]
        except Exception as e:  # noqa: BLE001
            if "AccessDenied" in str(e):
                raise CheckPrerequisiteMissing(
                    "this identity may not use SSM Run Command (expected for the CI verifier)"
                ) from e
            raise
        deadline = _time.time() + timeout + 30
        inv: dict = {}
        while _time.time() <= deadline:
            _time.sleep(2)
            try:
                inv = ssm.get_command_invocation(CommandId=cmd["CommandId"], InstanceId=instance)
            except ssm.exceptions.InvocationDoesNotExist:
                continue
            if inv["Status"] not in {"Pending", "InProgress", "Delayed"}:
                break
        else:
            # deadline passed on every path (including a missing invocation):
            # cancel so nothing keeps running on the host, then report a timeout
            try:
                ssm.cancel_command(CommandId=cmd["CommandId"], InstanceIds=[instance])
            except Exception:  # noqa: BLE001, S110 - best effort; the timeout is reported either way
                pass
            raise subprocess.TimeoutExpired(argv, timeout)

        def fetch(stream: str) -> str:
            key = f"ssm-output/{cmd['CommandId']}/{instance}/awsrunShellScript/0.awsrunShellScript/{stream}"
            try:
                return s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8", errors="replace")
            except s3.exceptions.NoSuchKey:
                return ""

        return CommandResult(argv, int(inv.get("ResponseCode", -1)), fetch("stdout"), fetch("stderr"))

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
MAX_SECRET_FILE = 64 * 1024


def load_environment(name: str, repo_root: Path = REPO_ROOT) -> RunContext:
    path = repo_root / "environments" / f"{name}.yaml"
    if not path.is_file():
        raise EnvironmentError_(f"unknown environment {name!r} ({path} not found)")
    return _context(name, _read_environment(path), repo_root)


PROFILE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


def load_profile(profile_dir: Path) -> RunContext:
    """Load a profile: a directory with ``environment.yaml`` and ``controls/``
    that describes a Compose project kept somewhere else on this machine.

    ``project_root`` is the checkout of the audited project (relative paths are
    resolved against the profile directory). Every command of a run starts
    there, so the Git, Compose and scanner checks look at that project and
    not at BlueForge."""
    profile_dir = profile_dir.resolve()
    path = profile_dir / "environment.yaml"
    if not path.is_file():
        raise EnvironmentError_(f"{profile_dir} is not a profile (environment.yaml not found)")
    env = _read_environment(path)
    if env["kind"] != "local":
        raise EnvironmentError_(f"{path}: a profile audits a local Compose project; 'kind' must be local")
    name = env.get("name", profile_dir.name)
    if not isinstance(name, str) or not PROFILE_NAME.match(name):
        raise EnvironmentError_(f"{path}: 'name' must match {PROFILE_NAME.pattern} (got {name!r})")
    root = env.get("project_root")
    if not isinstance(root, str) or not root:
        raise EnvironmentError_(f"{path}: 'project_root' is required")
    project_root = (profile_dir / root).resolve()
    if not project_root.is_dir():
        raise EnvironmentError_(f"{path}: project_root {project_root} is not a directory")
    if not (profile_dir / "controls").is_dir():
        raise EnvironmentError_(f"{profile_dir}: controls/ not found")
    ctx = _context(name, env, project_root, every_secret_file=True)
    ctx.profile_dir = profile_dir
    ctx.redactor.add_path(str(profile_dir), "<profile>")
    return ctx


def _read_environment(path: Path) -> dict[str, Any]:
    env = yaml.safe_load(path.read_text())
    if not isinstance(env, dict) or env.get("kind") not in ENV_KINDS:
        raise EnvironmentError_(f"{path}: 'kind' must be one of {sorted(ENV_KINDS)}")
    return env


def _context(name: str, env: dict[str, Any], repo_root: Path, every_secret_file: bool = False) -> RunContext:
    redactor = Redactor()
    redactor.add_path(str(repo_root.resolve()), "<repo>")
    redactor.add_path(str(Path.home()), "~")
    aws = env.get("aws") or {}
    redactor.redact_public_ips = env.get("kind") == "aws"
    if aws.get("account_id"):
        # Account details stay out of evidence that may be published.
        redactor.add_path(str(aws["account_id"]), "<account-id>")
    for cidr in aws.get("allowed_https_cidrs", []) or []:
        redactor.add_path(str(cidr), "<approved-cidr>")
        redactor.add_path(str(cidr).split("/")[0], "<operator-ip>")
    secrets: dict[str, str] = {}
    sdir = env.get("secrets_dir")
    if sdir:
        d = (repo_root / sdir).resolve()
        if d.is_dir():
            for f in sorted(d.iterdir()):
                if not f.is_file():
                    continue
                if f.name.startswith(("token_", "db_")):
                    value = f.read_text().strip()
                    secrets[f.name] = value
                    redactor.add(f.name, value)
                elif every_secret_file and f.stat().st_size <= MAX_SECRET_FILE:
                    # Another project names its secret files its own way: no
                    # value in that directory may reach the evidence.
                    redactor.add(f.name, f.read_text(errors="replace").strip())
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
