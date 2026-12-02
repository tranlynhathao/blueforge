"""Logging checks: events are correlatable across tiers, and credentials
never reach the log stream."""

from __future__ import annotations

import datetime as dt
import secrets
import time

from .. import docker, waflog
from ..httpclient import EdgeClient
from ..model import CheckOutcome
from ..spec import ParamSpec
from . import Check, register


def _since() -> str:
    return (dt.datetime.now(dt.UTC) - dt.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")


@register
class LocalLogCorrelation(Check):
    """Send one allowed and one WAF-blocked request and find each request ID
    in every tier that should have recorded it."""

    type = "log_correlation"
    env_kinds = frozenset({"local"})
    params = ParamSpec(required={"allowed_request": dict, "blocked_request": dict}, optional={"wait_seconds": int})

    def run(self, ctx, control, store):
        out = CheckOutcome()
        client = EdgeClient(ctx)
        since = _since()
        a = control.params["allowed_request"]
        b = control.params["blocked_request"]
        ra = client.request(a["method"], a["path"], actor=a.get("actor"))
        rb = client.request(b["method"], b["path"], actor=b.get("actor"))
        out.observe(
            "allowed request returned an edge request ID", bool(ra.request_id), "X-Request-ID", ra.request_id or None
        )
        out.observe(
            "blocked request returned an edge request ID", bool(rb.request_id), "X-Request-ID", rb.request_id or None
        )
        out.observe("blocked request was blocked", rb.status == 403, 403, rb.status)

        deadline = time.time() + control.params.get("wait_seconds", 15)
        found: dict[str, dict[str, bool]] = {}
        latency: dict[str, float] = {}
        while True:
            edge = docker.logs(ctx, "edge", since=since)
            api = docker.logs(ctx, "api", since=since)
            access = waflog.access_records(edge)
            audit = waflog.audit_records(edge)
            api_ids = {e.get("request_id") for e in docker.json_lines(api)}
            found = {
                "allowed": {
                    "edge_access": ra.request_id in access,
                    "api": ra.request_id in api_ids,
                    "waf_audit": ra.request_id in audit,
                },
                "blocked": {
                    "edge_access": rb.request_id in access,
                    "waf_audit": rb.request_id in audit,
                    "api": rb.request_id in api_ids,
                },
            }
            for key, resp in (("allowed", ra), ("blocked", rb)):
                if key not in latency and found[key]["edge_access"]:
                    latency[key] = round((time.time() - resp.sent_at) * 1000)
            done = all(found["allowed"][t] for t in ("edge_access", "api")) and all(
                found["blocked"][t] for t in ("edge_access", "waf_audit")
            )
            if done or time.time() > deadline:
                break
            time.sleep(0.5)

        out.observe("allowed: edge access log", found["allowed"]["edge_access"], True, found["allowed"]["edge_access"])
        out.observe("allowed: API log", found["allowed"]["api"], True, found["allowed"]["api"])
        out.observe(
            "allowed: no WAF audit record", not found["allowed"]["waf_audit"], False, found["allowed"]["waf_audit"]
        )
        out.observe("blocked: edge access log", found["blocked"]["edge_access"], True, found["blocked"]["edge_access"])
        out.observe("blocked: WAF audit record", found["blocked"]["waf_audit"], True, found["blocked"]["waf_audit"])
        out.observe("blocked: never reached API", not found["blocked"]["api"], False, found["blocked"]["api"])
        out.evidence.append(
            store.write(
                control.id,
                "correlation.json",
                {
                    "allowed": {**ra.summary(), "found_in": found["allowed"]},
                    "blocked": {**rb.summary(), "found_in": found["blocked"]},
                    "time_to_edge_log_ms": latency,
                    "measurement_note": "local Docker json-file log driver; not representative of CloudWatch ingestion",
                },
            )
        )
        audit = waflog.audit_records(docker.logs(ctx, "edge", since=since))
        if rb.request_id in audit:
            out.evidence.append(store.write(control.id, "blocked-audit-record.json", audit[rb.request_id]))
        return out


@register
class LogHygiene(Check):
    """Make authenticated requests carrying known secrets (bearer tokens and a
    password-shaped query parameter), then scan every service log for them."""

    type = "log_hygiene"
    env_kinds = frozenset({"local"})
    params = ParamSpec(required={"services": list, "actors": list})

    def run(self, ctx, control, store):
        out = CheckOutcome()
        client = EdgeClient(ctx)
        since = _since()
        canary = "bfcanary" + secrets.token_hex(12)
        ctx.redactor.add("query_canary", canary)
        for actor in control.params["actors"]:
            client.request("GET", f"/api/v1/accounts/acc_{actor}01", actor=actor)
            client.request("GET", f"/api/v1/accounts/acc_{actor}01?password={canary}", actor=actor)
        time.sleep(2)
        report = {}
        for svc in control.params["services"]:
            text = docker.logs(ctx, svc, since=since)
            hits = sorted(set(ctx.redactor.contains_secret(text)))
            lines = len(text.splitlines())
            out.observe(
                f"{svc}: no credentials in {lines} log lines",
                lines > 0 and not hits,
                [],
                hits or ("no log lines captured" if lines == 0 else []),
            )
            report[svc] = {"lines_scanned": lines, "secret_labels_found": hits}
        report["method"] = (
            "authenticated requests with real local tokens plus a random canary in a "
            "password query parameter; logs scanned for exact values and credential patterns"
        )
        out.evidence.append(store.write(control.id, "log-hygiene.json", report))
        return out
