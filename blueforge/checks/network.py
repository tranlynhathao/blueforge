"""Network exposure checks from real vantage points.

``container_reachability`` starts a throw-away probe container attached to one
Compose network and attempts TCP connections, so it measures what a
compromised container on that network could reach. Every set of probes
should include a positive control (a target that must be reachable) so that
a broken probe cannot pass as "blocked".

``external_port_scan`` uses nmap from the runner host against the edge
address and compares open ports with the allowlist.
"""

from __future__ import annotations

import re

import defusedxml.ElementTree as ET

from .. import docker
from ..model import CheckOutcome, CheckPrerequisiteMissing
from ..spec import ParamSpec, SpecError
from . import HOSTNAME, SERVICE, Check, register, require_match, require_port

IMAGE = re.compile(r"^[a-z0-9./:@_-]{1,200}$")

PROBE_TARGETS_INTERNET = {"internet": ("1.1.1.1", 443)}


@register
class ContainerReachability(Check):
    type = "container_reachability"
    env_kinds = frozenset({"local", "aws"})
    params = ParamSpec(required={"probes": list}, optional={"probe_image": str})

    def validate_values(self, where, params):
        if not params["probes"]:
            raise SpecError(f"{where}: at least one probe required")
        expects = set()
        for p in params["probes"]:
            if not isinstance(p, dict) or set(p) - {"network", "target", "port", "expect"}:
                raise SpecError(f"{where}: probe must have network, target, port, expect")
            require_match(where, SERVICE, p.get("network"), "network")
            if p.get("target") != "internet":
                require_match(where, HOSTNAME, p.get("target"), "target")
                require_port(where, p.get("port"))
            if p.get("expect") not in ("reachable", "unreachable"):
                raise SpecError(f"{where}: expect must be reachable or unreachable")
            expects.add(p["expect"])
        if "unreachable" in expects and "reachable" not in expects:
            raise SpecError(f"{where}: unreachable probes need at least one reachable positive control")
        if "probe_image" in params:
            require_match(where, IMAGE, params["probe_image"], "image")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        proj = docker.project(ctx)
        image = control.params.get("probe_image") or ctx.env.get("probe_image")
        if not image:
            raise CheckPrerequisiteMissing("no probe image configured")
        docker.containers(ctx)  # fails as NOT_TESTED when the stack is down
        transcript = []
        for p in control.params["probes"]:
            host, port = PROBE_TARGETS_INTERNET["internet"] if p["target"] == "internet" else (p["target"], p["port"])
            net = f"{proj}_{p['network']}"
            res = ctx.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    net,
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--entrypoint",
                    "nc",
                    image,
                    "-z",
                    "-w",
                    "3",
                    host,
                    str(port),
                ],
                timeout=30,
            )
            if "network" in res.stderr and "not found" in res.stderr:
                raise CheckPrerequisiteMissing(f"network {net} not found")
            reachable = res.returncode == 0
            label = f"{p['network']} -> {p['target']}:{port}"
            out.observe(
                label,
                reachable == (p["expect"] == "reachable"),
                p["expect"],
                "reachable" if reachable else "unreachable",
            )
            transcript.append(res.to_text())
        out.evidence.append(store.write(control.id, "probes.txt", "\n".join(transcript)))
        return out


def parse_nmap_ports(xml_text: str) -> dict[int, str]:
    root = ET.fromstring(xml_text)
    ports: dict[int, str] = {}
    for port in root.iter("port"):
        state = port.find("state")
        if state is not None:
            ports[int(port.get("portid", "0"))] = state.get("state", "unknown")
    return ports


@register
class ExternalPortScan(Check):
    type = "external_port_scan"
    env_kinds = frozenset({"local", "aws"})
    params = ParamSpec(required={"ports": list, "expect_open": list})

    def validate_values(self, where, params):
        for p in params["ports"] + params["expect_open"]:
            require_port(where, p)
        if not set(params["expect_open"]) <= set(params["ports"]):
            raise SpecError(f"{where}: expect_open must be a subset of ports")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        target = (ctx.env.get("edge") or {}).get("connect_address")
        if not target:
            raise CheckPrerequisiteMissing("edge.connect_address not configured")
        ports = ",".join(str(p) for p in control.params["ports"])
        res = ctx.run(["nmap", "-Pn", "-sT", "-n", "--reason", "-p", ports, "-oX", "-", target], timeout=180)
        out.evidence.append(store.write(control.id, "nmap.xml", res.stdout))
        if res.returncode != 0:
            raise RuntimeError(f"nmap failed: {res.stderr.strip()[:200]}")
        states = parse_nmap_ports(res.stdout)
        expect_open = set(control.params["expect_open"])
        for p in control.params["ports"]:
            state = states.get(p, "missing")
            want = "open" if p in expect_open else "not open"
            ok = (state == "open") if p in expect_open else (state != "open")
            out.observe(f"{target}:{p}", ok, want, state)
        return out
