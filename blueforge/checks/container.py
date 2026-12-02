"""Container runtime privilege checks based on `docker inspect`."""

from __future__ import annotations

from typing import Any

from .. import docker
from ..model import CheckOutcome
from ..spec import ParamSpec
from . import SERVICE, Check, register, require_match

DANGEROUS_MOUNTS = ("/var/run/docker.sock", "/run/docker.sock", "/proc", "/sys", "/etc", "/")


def evaluate_hardening(svc: str, doc: dict[str, Any], read_only_exempt: set[str], out: CheckOutcome) -> None:
    hc = doc["HostConfig"]
    cfg = doc["Config"]
    user = (cfg.get("User") or "").split(":")[0]
    out.observe(
        f"{svc}: runs as non-root user", user not in ("", "0", "root"), "non-root", user or "(image default: root)"
    )
    out.observe(f"{svc}: not privileged", not hc.get("Privileged"), False, hc.get("Privileged"))
    drop = [c.upper() for c in (hc.get("CapDrop") or [])]
    out.observe(f"{svc}: drops all capabilities", "ALL" in drop, ["ALL"], drop)
    out.observe(f"{svc}: adds no capabilities", not hc.get("CapAdd"), [], hc.get("CapAdd") or [])
    sec = hc.get("SecurityOpt") or []
    nnp = any(s.replace("=", ":") in ("no-new-privileges:true", "no-new-privileges") for s in sec)
    out.observe(f"{svc}: no-new-privileges", nnp, "no-new-privileges:true", sec)
    if svc in read_only_exempt:
        out.observe(
            f"{svc}: read-only root filesystem (exempt)",
            True,
            "exception",
            hc.get("ReadonlyRootfs"),
            note="documented exception; see control exception reference",
        )
    else:
        out.observe(f"{svc}: read-only root filesystem", bool(hc.get("ReadonlyRootfs")), True, hc.get("ReadonlyRootfs"))
    for ns in ("NetworkMode", "PidMode", "IpcMode", "UTSMode"):
        val = hc.get(ns) or ""
        out.observe(f"{svc}: {ns} not host", val != "host", "not host", val or "(default)")
    out.observe(f"{svc}: memory limit set", (hc.get("Memory") or 0) > 0, "> 0", hc.get("Memory"))
    out.observe(f"{svc}: pids limit set", (hc.get("PidsLimit") or 0) > 0, "> 0", hc.get("PidsLimit"))
    risky = []
    for m in doc.get("Mounts", []):
        src = m.get("Source", "")
        if m.get("Type") == "bind" and (src in DANGEROUS_MOUNTS or src.endswith("docker.sock")):
            risky.append(src)
    out.observe(f"{svc}: no sensitive host mounts", not risky, [], risky)


@register
class ContainerHardening(Check):
    type = "container_hardening"
    env_kinds = frozenset({"local", "aws"})
    params = ParamSpec(required={"services": list}, optional={"read_only_exempt": list})

    def validate_values(self, where, params):
        for s in params["services"] + params.get("read_only_exempt", []):
            require_match(where, SERVICE, s, "service name")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        found = docker.containers(ctx)
        inspected = {}
        for svc in control.params["services"]:
            if not out.observe(f"{svc}: container running", svc in found, "running", svc in found):
                continue
            doc = found[svc]
            inspected[svc] = {
                "Config": {"User": doc["Config"].get("User"), "Image": doc["Config"].get("Image")},
                "HostConfig": {
                    k: doc["HostConfig"].get(k)
                    for k in (
                        "Privileged",
                        "CapAdd",
                        "CapDrop",
                        "SecurityOpt",
                        "ReadonlyRootfs",
                        "NetworkMode",
                        "PidMode",
                        "IpcMode",
                        "UTSMode",
                        "Memory",
                        "PidsLimit",
                    )
                },
                "Mounts": doc.get("Mounts", []),
            }
            evaluate_hardening(svc, doc, set(control.params.get("read_only_exempt", [])), out)
        out.evidence.append(store.write(control.id, "docker-inspect.json", inspected))
        return out


@register
class PublishedPorts(Check):
    """Only allowlisted services may publish host ports, only on allowed
    addresses. Reads runtime state, not compose.yaml, and looks at both the
    configured bindings (HostConfig.PortBindings) and the effective ones
    (NetworkSettings.Ports). Docker silently leaves a binding inactive when
    the container is only on internal networks; it becomes live as soon as a
    non-internal network is attached, so a configured binding is a finding
    even while it is inactive."""

    type = "docker_published_ports"
    env_kinds = frozenset({"local", "aws"})
    params = ParamSpec(required={"allowed": dict}, optional={"bind_addresses": list})

    def validate_values(self, where, params):
        for svc, ports in params["allowed"].items():
            require_match(where, SERVICE, svc, "service name")
            if not isinstance(ports, list):
                from ..spec import SpecError

                raise SpecError(f"{where}: allowed.{svc} must be a list of ports")

    @staticmethod
    def _bindings(mapping: dict | None) -> list[tuple[str, str, int]]:
        out = []
        for cport, hostbinds in (mapping or {}).items():
            for b in hostbinds or []:
                out.append((cport, b.get("HostIp", "") or "0.0.0.0", int(b.get("HostPort") or 0)))  # noqa: S104
        return sorted(set(out))

    def run(self, ctx, control, store):
        out = CheckOutcome()
        allowed: dict[str, list[int]] = control.params["allowed"]
        binds = set(control.params.get("bind_addresses", []))
        observed: dict[str, dict[str, list[str]]] = {}
        for svc, doc in sorted(docker.containers(ctx).items()):
            effective = self._bindings(doc.get("NetworkSettings", {}).get("Ports"))
            configured = self._bindings(doc.get("HostConfig", {}).get("PortBindings"))
            fmt = lambda bs: [f"{ip}:{hp}->{cp}" for cp, ip, hp in bs]  # noqa: E731
            observed[svc] = {"effective": fmt(effective), "configured": fmt(configured)}
            for label, bs in (("effective", effective), ("configured", configured)):
                unexpected = [f"{ip}:{hp}" for _, ip, hp in bs if hp not in allowed.get(svc, [])]
                out.observe(
                    f"{svc}: only allowlisted host ports ({label})",
                    not unexpected,
                    allowed.get(svc, []),
                    unexpected or [f"{ip}:{hp}" for _, ip, hp in bs],
                )
                if binds and bs:
                    bad = [f"{ip}:{hp}" for _, ip, hp in bs if ip not in binds]
                    out.observe(f"{svc}: bound only to {sorted(binds)} ({label})", not bad, sorted(binds), bad or "ok")
        out.evidence.append(store.write(control.id, "published-ports.json", observed))
        return out
