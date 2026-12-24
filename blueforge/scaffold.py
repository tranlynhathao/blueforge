"""Starter profile for a Compose project that BlueForge did not build.

``blueforge init`` reads the running containers of a Compose project and
writes a profile: ``environment.yaml`` plus a first control file. The profile
states a baseline (loopback-only ports, hardened containers, no fixable
HIGH/CRITICAL image vulnerabilities, no secrets in Git), not the observed
state, so a first run is expected to fail where the project is weaker than
the baseline. The one value copied from the observed state is the list of
published ports, and the generated file says so: review it before relying on
NET-001.

Reading the containers and writing the files are separate, so the generated
controls can be tested without Docker.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from .checks import SERVICE
from .context import PROFILE_NAME, RunContext
from .model import CheckPrerequisiteMissing

# Ports whose listener holds data: a network with one of these is probed for
# a route to the Internet even when it is not declared internal.
DATASTORE_PORTS = {
    1433: "SQL Server",
    3306: "MySQL",
    5432: "PostgreSQL",
    5672: "AMQP",
    6379: "Redis",
    9092: "Kafka",
    9200: "Elasticsearch",
    11211: "memcached",
    27017: "MongoDB",
}
DEFAULT_PROBE_IMAGE = "busybox:stable"
# Directories of generated material that the secret scan skips. Each one is
# also forbidden in Git by SEC-002, so skipping it cannot hide a committed file.
GENERATED_DIRS = (".venv", "node_modules", "__pycache__", "target", ".terraform")
_NETWORK = SERVICE
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9./:@_-]{0,200}$")
_URL_PATH = re.compile(r"^/[A-Za-z0-9._~/%-]{0,300}$")


class ScaffoldError(Exception):
    pass


def unscanned_dirs(secrets_dir: str | None) -> list[str]:
    """Path patterns the generated gitleaks configuration skips and SEC-002 forbids."""
    names = ([secrets_dir.strip("/")] if secrets_dir else []) + list(GENERATED_DIRS)
    return [rf"(^|/){re.escape(n)}/" for n in names]


@dataclass
class Service:
    name: str
    image: str
    networks: list[str]  # Compose network names, without the project prefix
    exposed: list[int]  # TCP ports the image or service declares
    published: list[int]  # host ports configured for the container


@dataclass
class Discovery:
    project: str
    working_dir: str | None
    compose_files: list[str]
    services: list[Service]
    internal: dict[str, bool]  # Compose network name -> declared internal
    skipped: list[str] = field(default_factory=list)


def from_inspect(project: str, containers: list[dict[str, Any]], networks: list[dict[str, Any]]) -> Discovery:
    """Build a Discovery from ``docker inspect`` documents of the project's
    containers and of the networks they are attached to."""
    prefix = f"{project}_"
    internal: dict[str, bool] = {}
    for n in networks:
        name = n.get("Name", "")
        if name.startswith(prefix) and _NETWORK.match(name[len(prefix) :]):
            internal[name[len(prefix) :]] = bool(n.get("Internal"))
    services: dict[str, Service] = {}
    skipped: list[str] = []
    working_dir, files = None, []
    for doc in containers:
        labels = doc.get("Config", {}).get("Labels") or {}
        if labels.get("com.docker.compose.project") != project:
            continue
        name = labels.get("com.docker.compose.service", "")
        if not SERVICE.match(name):
            skipped.append(f"service {name!r}: name is outside the pattern controls accept")
            continue
        working_dir = working_dir or labels.get("com.docker.compose.project.working_dir")
        files = files or [f for f in labels.get("com.docker.compose.project.config_files", "").split(",") if f]
        attached = sorted(
            n[len(prefix) :]
            for n in (doc.get("NetworkSettings", {}).get("Networks") or {})
            if n.startswith(prefix) and n[len(prefix) :] in internal
        )
        exposed = sorted(
            int(p.split("/")[0]) for p in (doc.get("Config", {}).get("ExposedPorts") or {}) if p.endswith("/tcp")
        )
        published = sorted(
            {
                int(b["HostPort"])
                for binds in (doc.get("HostConfig", {}).get("PortBindings") or {}).values()
                for b in binds or []
                if b.get("HostPort")
            }
        )
        image = doc.get("Config", {}).get("Image", "")
        services[name] = Service(name, image, attached, exposed, published)
    if not services:
        raise ScaffoldError(f"no usable service found for Compose project {project!r}")
    return Discovery(project, working_dir, files, [services[k] for k in sorted(services)], internal, skipped)


def discover(ctx: RunContext) -> Discovery:
    """Read the running containers of ``ctx.env['compose_project']``."""
    project = ctx.env["compose_project"]
    ps = ctx.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}"])
    if ps.returncode != 0:
        raise CheckPrerequisiteMissing(f"docker unavailable: {ps.stderr.strip()[:200]}")
    ids = ps.stdout.split()
    if not ids:
        raise ScaffoldError(f"no running containers for Compose project {project!r}; start it first")
    containers = json.loads(ctx.run(["docker", "inspect", *ids]).stdout)
    names = sorted({n for d in containers for n in (d.get("NetworkSettings", {}).get("Networks") or {})})
    networks = json.loads(ctx.run(["docker", "network", "inspect", *names]).stdout) if names else []
    return from_inspect(project, containers, networks)


def _control(cid: str, title: str, family: str, severity: str, rationale: str, check: dict[str, Any]) -> dict:
    return {
        "id": cid,
        "title": title,
        "family": family,
        "severity": severity,
        "environments": ["local"],
        "rationale": rationale,
        "check": check,
    }


def _edge(url: str) -> tuple[dict[str, Any], str]:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScaffoldError(f"--url must be http://host[:port][/path] or https://..., got {url!r}")
    path = parts.path or "/"
    if not _URL_PATH.match(path) or parts.query:
        raise ScaffoldError(f"--url path {path!r} is outside what an HTTP control accepts")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    edge: dict[str, Any] = {"scheme": parts.scheme, "server_name": parts.hostname, "connect_address": parts.hostname}
    edge["https_port" if parts.scheme == "https" else "http_port"] = port
    return edge, path


def build(
    d: Discovery,
    *,
    name: str,
    project_root: str,
    compose_files: list[str],
    secrets_dir: str | None = None,
    is_git: bool = True,
    url: str | None = None,
    probe_image: str = DEFAULT_PROBE_IMAGE,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Return (environment, controls, notes) for a discovered project."""
    if not PROFILE_NAME.match(name):
        raise ScaffoldError(f"profile name must match {PROFILE_NAME.pattern}, got {name!r}")
    notes = list(d.skipped)
    names = [s.name for s in d.services]
    images = sorted({s.image for s in d.services if _IMAGE.match(s.image)})
    for s in d.services:
        if not _IMAGE.match(s.image):
            notes.append(f"image {s.image!r} of {s.name}: not scanned (name outside the accepted pattern)")
    env: dict[str, Any] = {
        "name": name,
        "kind": "local",
        "compose_project": d.project,
        "project_root": project_root,
        "compose_files": compose_files,
        "probe_image": probe_image,
        "images": images,
    }
    if secrets_dir:
        env["secrets_dir"] = secrets_dir

    controls = [
        _control(
            "NET-001",
            "Host ports are published only by the listed services, on loopback",
            "network_exposure",
            "high",
            "The allowlist below was copied from what the project published when the profile was "
            "generated: it is the observed state, not an approved one. Remove every port that is not "
            "meant to be reachable from the host, then keep the file under review. A port bound to "
            "0.0.0.0 is reachable from the whole network segment, not only from this machine.",
            {
                "type": "docker_published_ports",
                "params": {
                    "allowed": {s.name: s.published for s in d.services if s.published},
                    "bind_addresses": ["127.0.0.1"],
                },
            },
        )
    ]

    probes: list[dict[str, Any]] = []
    for net in sorted(d.internal):
        members = [s for s in d.services if net in s.networks and s.exposed]
        stores = [s for s in members if set(s.exposed) & set(DATASTORE_PORTS)]
        if not members or not (d.internal[net] or stores):
            continue
        anchor = (stores or members)[0]
        port = next((p for p in anchor.exposed if p in DATASTORE_PORTS), anchor.exposed[0])
        probes.append({"network": net, "target": anchor.name, "port": port, "expect": "reachable"})
        probes.append({"network": net, "target": "internet", "expect": "unreachable"})
    if probes:
        controls.append(
            _control(
                "NET-002",
                "Networks that hold a data store have no route to the Internet",
                "network_exposure",
                "high",
                "A container on the data network that is taken over must not be able to send data out "
                "or download tools. Each network is probed from a throw-away container attached to it; "
                "the reachable probe on the same network shows the probe itself works.",
                {"type": "container_reachability", "params": {"probes": probes}},
            )
        )
    else:
        notes.append("NET-002 not generated: no project network has a service with a declared TCP port")

    controls.append(
        _control(
            "CTR-001",
            "Containers run unprivileged with a minimal runtime surface",
            "container_privileges",
            "high",
            "Non-root user, no added capabilities, no privilege escalation, a read-only root "
            "filesystem and resource limits bound what a compromised process can do. A service that "
            "cannot meet one item needs a written exception (read_only_exempt), not a silent pass.",
            {"type": "container_hardening", "params": {"services": names}},
        )
    )
    if compose_files:
        controls.append(
            _control(
                "DRF-001",
                "Running containers match the committed Compose definition",
                "drift",
                "medium",
                "A container changed by hand, or started from an edited file, is not the reviewed "
                "configuration. Compose records a hash of each service definition; it is recomputed "
                "from the files and compared.",
                {"type": "compose_drift", "params": {"services": names}},
            )
        )
    else:
        notes.append("DRF-001 not generated: the Compose files are not inside the project root")

    if url:
        edge, path = _edge(url)
        env["edge"] = edge
        controls.append(
            _control(
                "SVC-001",
                "The public listener sets basic response hardening and refuses TRACE",
                "service_configuration",
                "medium",
                "A starting point: add the routes that must require authentication and the status "
                "each one must return.",
                {
                    "type": "http_expect",
                    "params": {
                        "requests": [
                            {
                                "name": "entry point",
                                "method": "GET",
                                "path": path,
                                # the entry point may be a page, not JSON
                                "headers": {"Accept": "*/*"},
                                "expect_status": [200, 204, 301, 302, 307, 308, 401, 403, 404],
                                "expect_headers": {"X-Content-Type-Options": "^nosniff$"},
                                "forbid_headers": ["X-Powered-By"],
                            },
                            {
                                "name": "TRACE refused",
                                "method": "TRACE",
                                "path": path,
                                "expect_status": [400, 403, 404, 405, 501],
                            },
                        ]
                    },
                },
            )
        )
        if edge["scheme"] == "https":
            controls.append(
                _control(
                    "TLS-001",
                    "The listener offers only TLS 1.2 and 1.3 with strong ciphers",
                    "tls",
                    "high",
                    "Older protocol versions and weak ciphers allow downgrade and decryption attacks.",
                    {
                        "type": "tls_policy",
                        "params": {"allowed_protocols": ["TLSv1.2", "TLSv1.3"], "min_grade": "A"},
                    },
                )
            )
        else:
            notes.append(
                "TLS-001 not generated: the URL is plain HTTP. That is acceptable only while NET-001 "
                "keeps the port on loopback"
            )
    else:
        notes.append("SVC-001 and TLS-001 not generated: pass --url to add HTTP and TLS controls")

    if images:
        controls.append(
            _control(
                "VUL-001",
                "Images have no fixable HIGH or CRITICAL vulnerabilities",
                "vulnerability",
                "high",
                "A vulnerability with a published fix is the cheapest one to remove. Unfixed ones are "
                "listed in the evidence and do not fail the control.",
                {"type": "trivy_image", "params": {"images": images, "fail_on": ["CRITICAL", "HIGH"]}},
            )
        )
    if is_git:
        controls.append(
            _control(
                "SEC-001",
                "No secrets in Git history or in the working tree",
                "secrets",
                "critical",
                "A leaked credential in history stays leaked after it is deleted from the tree.",
                {"type": "gitleaks_scan", "params": {}},
            )
        )
        controls.append(
            _control(
                "SEC-002",
                "Key material, local secrets and state files are never tracked",
                "secrets",
                "critical",
                "Defence in depth for SEC-001: a file that does not look like a secret to a scanner "
                "can still hold one. The directory patterns are the ones the secret scan skips "
                "(gitleaks.toml): a file tracked there would never be scanned, so it fails here.",
                {
                    "type": "no_tracked_sensitive_files",
                    "params": {
                        "forbidden_patterns": [
                            # every directory the secret scan skips must stay out of Git
                            *unscanned_dirs(secrets_dir or ".secrets"),
                            r"\.tfstate(\.|$)",
                            r"\.(pem|key|p12|pfx|jks)$",
                            r"(^|/)\.env$",
                            r"(^|/)id_(rsa|ed25519|ecdsa)$",
                        ]
                    },
                },
            )
        )
    else:
        notes.append("SEC-001 and SEC-002 not generated: the project root is not a Git repository")
    return env, controls, notes


class _Dumper(yaml.SafeDumper):
    """Plain YAML: a list used by two controls is written twice, not as an anchor."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def _dump(doc: Any) -> str:
    return yaml.dump(doc, Dumper=_Dumper, sort_keys=False, width=100)


GITLEAKS_CONFIG = """\
# Default rules, minus directories that hold local-only generated material.
# SEC-002 forbids every one of these directories in Git. Keep the two lists
# equal: a directory skipped here and allowed there is a blind spot.
[extend]
useDefault = true

[[allowlists]]
description = "Local generated secrets and tool caches (git-ignored)"
paths = [
{paths}
]
"""


def write_profile(
    out: Path, env: dict[str, Any], controls: list[dict[str, Any]], notes: list[str], secrets_dir: str | None
) -> list[Path]:
    if out.exists() and any(out.iterdir()):
        raise ScaffoldError(f"{out} exists and is not empty")
    (out / "controls").mkdir(parents=True)
    written = []

    def emit(rel: str, text: str) -> None:
        path = out / rel
        path.write_text(text, encoding="utf-8")
        written.append(path)

    emit(
        "environment.yaml",
        f"# Profile for the Compose project {env['compose_project']!r}, generated by `blueforge init`.\n"
        "# project_root is relative to this file. Run with: blueforge verify --profile <this directory>\n" + _dump(env),
    )
    header = (
        "# Baseline controls generated by `blueforge init`. They state what the project\n"
        "# should meet, so a first run is expected to fail where it does not.\n"
    )
    if notes:
        header += "#\n# Not covered, and why:\n" + "".join(f"#   - {n}\n" for n in notes)
    emit("controls/10-baseline.yaml", header + _dump({"controls": controls}))
    ignored = unscanned_dirs(secrets_dir)
    emit("gitleaks.toml", GITLEAKS_CONFIG.format(paths="\n".join(f"  '''{p}'''," for p in ignored)))
    emit(".gitignore", "runs/\n")
    return written


def relative_root(project_root: Path, out: Path) -> str:
    return os.path.relpath(project_root.resolve(), out.resolve())
