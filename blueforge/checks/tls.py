"""TLS policy verification using nmap's ssl-enum-ciphers and a verified
handshake from the runner."""

from __future__ import annotations

import datetime as dt
import socket
import ssl

import defusedxml.ElementTree as ET

from ..httpclient import EdgeClient
from ..model import CheckOutcome, CheckPrerequisiteMissing
from ..spec import ParamSpec, SpecError
from . import Check, register

PROTOCOLS = {"SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
GRADES = "ABCDEF"


def parse_ssl_enum(xml_text: str) -> dict[str, object]:
    """Return {"protocols": {name: [cipher grades]}, "least_strength": grade}."""
    root = ET.fromstring(xml_text)
    result: dict[str, object] = {"protocols": {}, "least_strength": None}
    for script in root.iter("script"):
        if script.get("id") != "ssl-enum-ciphers":
            continue
        for table in script.findall("table"):
            proto = table.get("key")
            grades = []
            for ct in table.iter("table"):
                if ct.get("key") is None:  # cipher entries are unnamed tables
                    for elem in ct.findall("elem"):
                        if elem.get("key") == "strength":
                            grades.append(elem.text)
            result["protocols"][proto] = grades  # type: ignore[index]
        for elem in script.findall("elem"):
            if elem.get("key") == "least strength":
                result["least_strength"] = elem.text
    return result


@register
class TlsPolicy(Check):
    type = "tls_policy"
    params = ParamSpec(required={"allowed_protocols": list, "min_grade": str}, optional={"min_days_valid": int})

    def validate_values(self, where, params):
        if not set(params["allowed_protocols"]) <= PROTOCOLS:
            raise SpecError(f"{where}: unknown protocol in allowed_protocols")
        if params["min_grade"] not in GRADES:
            raise SpecError(f"{where}: min_grade must be one of {GRADES}")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        edge = ctx.env.get("edge") or {}
        addr, port = edge.get("connect_address"), int(edge.get("https_port", 443))
        if not addr:
            raise CheckPrerequisiteMissing("edge.connect_address not configured")
        res = ctx.run(
            ["nmap", "-Pn", "-n", "-p", str(port), "--script", "ssl-enum-ciphers", "-oX", "-", addr], timeout=240
        )
        out.evidence.append(store.write(control.id, "nmap-ssl-enum-ciphers.xml", res.stdout))
        if res.returncode != 0:
            raise RuntimeError(f"nmap failed: {res.stderr.strip()[:200]}")
        parsed = parse_ssl_enum(res.stdout)
        offered = set(parsed["protocols"])  # type: ignore[arg-type]
        allowed = set(control.params["allowed_protocols"])
        out.observe(
            "protocols offered are allowlisted", bool(offered) and offered <= allowed, sorted(allowed), sorted(offered)
        )
        least = parsed["least_strength"] if isinstance(parsed["least_strength"], str) else None
        min_grade = control.params["min_grade"]
        out.observe(
            "weakest cipher grade",
            least is not None and GRADES.index(least) <= GRADES.index(min_grade),
            f">= {min_grade}",
            least,
        )

        # Verified handshake: certificate chain and hostname against the env CA.
        client = EdgeClient(ctx)
        with socket.create_connection((addr, port), timeout=10) as sock:
            with client.ssl.wrap_socket(sock, server_hostname=client.server_name) as tls:
                cert = tls.getpeercert()
                version = tls.version()
        not_after = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.UTC)
        days = (not_after - dt.datetime.now(dt.UTC)).days
        out.observe("certificate verifies for server name", True, client.server_name, version)
        min_days = control.params.get("min_days_valid", 7)
        out.observe("certificate validity remaining", days >= min_days, f">= {min_days} days", f"{days} days")
        out.evidence.append(
            store.write(
                control.id,
                "handshake.json",
                {
                    "server_name": client.server_name,
                    "negotiated": version,
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "not_after": not_after.isoformat(),
                    "parsed_enum": parsed,
                },
            )
        )
        return out
