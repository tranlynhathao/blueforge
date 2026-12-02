"""HTTP behaviour checks against the edge (routing, authz, headers)."""

from __future__ import annotations

import re

from ..httpclient import EdgeClient
from ..model import CheckOutcome
from ..spec import ParamSpec, SpecError
from . import Check, register

_PATH = re.compile(r"^/[A-Za-z0-9._~/%?=&:-]{0,300}$")
_ACTOR = re.compile(r"^[a-z]{2,32}$")
_METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE"}


@register
class HttpExpect(Check):
    """Send fixed requests and assert status codes and headers.

    Each request is {name, method, path, actor?, body?, headers?, expect_status,
    expect_headers?, forbid_headers?}. Header expectations are regexes.
    """

    type = "http_expect"
    params = ParamSpec(required={"requests": list})

    def validate_values(self, where, params):
        for r in params["requests"]:
            if not isinstance(r, dict):
                raise SpecError(f"{where}: request must be a mapping")
            allowed = {
                "name",
                "method",
                "path",
                "actor",
                "body",
                "headers",
                "expect_status",
                "expect_headers",
                "forbid_headers",
            }
            if set(r) - allowed:
                raise SpecError(f"{where}: unknown request keys {sorted(set(r) - allowed)}")
            if r.get("method") not in _METHODS:
                raise SpecError(f"{where}: invalid method {r.get('method')!r}")
            if not isinstance(r.get("path"), str) or not _PATH.match(r["path"]):
                raise SpecError(f"{where}: invalid path {r.get('path')!r}")
            if "actor" in r and not _ACTOR.match(str(r["actor"])):
                raise SpecError(f"{where}: invalid actor")
            st = r.get("expect_status")
            if not (isinstance(st, int) or (isinstance(st, list) and all(isinstance(s, int) for s in st))):
                raise SpecError(f"{where}: expect_status must be int or list of int")
            for h in (r.get("expect_headers") or {}).values():
                re.compile(h)

    def run(self, ctx, control, store):
        out = CheckOutcome()
        client = EdgeClient(ctx)
        transcript = []
        for r in control.params["requests"]:
            resp = client.request(
                r["method"], r["path"], actor=r.get("actor"), body=r.get("body"), headers=r.get("headers")
            )
            want = r["expect_status"] if isinstance(r["expect_status"], list) else [r["expect_status"]]
            out.observe(f"{r['name']}: status", resp.status in want, want, resp.status)
            for h, pattern in (r.get("expect_headers") or {}).items():
                val = resp.headers.get(h.lower())
                out.observe(
                    f"{r['name']}: header {h}", val is not None and re.search(pattern, val) is not None, pattern, val
                )
            for h in r.get("forbid_headers") or []:
                out.observe(
                    f"{r['name']}: header {h} absent",
                    h.lower() not in resp.headers,
                    "absent",
                    resp.headers.get(h.lower()),
                )
            transcript.append(
                {
                    **resp.summary(),
                    "name": r["name"],
                    "response_headers": resp.headers,
                    "response_body_prefix": resp.body[:300],
                }
            )
        out.evidence.append(store.write(control.id, "http-transcript.json", transcript))
        return out
