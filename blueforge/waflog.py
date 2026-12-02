"""Parsing of ModSecurity v3 JSON audit records and edge access logs."""

from __future__ import annotations

import time
from typing import Any

from . import docker
from .context import RunContext


def audit_records(text: str) -> dict[str, dict[str, Any]]:
    """Map transaction unique_id (== edge request_id) -> condensed record."""
    out: dict[str, dict[str, Any]] = {}
    for obj in docker.json_lines(text):
        tx = obj.get("transaction")
        if not isinstance(tx, dict):
            continue
        rules = []
        for m in tx.get("messages", []) or []:
            d = m.get("details", {}) or {}
            rules.append(
                {
                    "rule_id": d.get("ruleId"),
                    "message": m.get("message"),
                    "data": (d.get("data") or "")[:300],
                    "severity": d.get("severity"),
                    "tags": [t for t in d.get("tags", []) if t.startswith(("attack-", "paranoia-level"))],
                }
            )
        out[tx.get("unique_id", "")] = {
            "unique_id": tx.get("unique_id"),
            "time_stamp": tx.get("time_stamp"),
            "uri": (tx.get("request") or {}).get("uri"),
            "method": (tx.get("request") or {}).get("method"),
            "http_code": (tx.get("response") or {}).get("http_code"),
            "interrupted": tx.get("is_interrupted"),
            "rules": rules,
        }
    return out


def access_records(text: str) -> dict[str, dict[str, Any]]:
    return {o["request_id"]: o for o in docker.json_lines(text) if o.get("event_type") == "edge.access"}


def wait_for_audit(
    ctx: RunContext, request_ids: set[str], since: str, timeout: float = 20.0
) -> tuple[dict[str, dict[str, Any]], dict[str, float], str]:
    """Poll edge logs until audit records for all request_ids appear.

    Returns (records, first_seen_epoch per request id, raw log text). Locally
    this measures log availability via the Docker log driver; in AWS the
    equivalent is CloudWatch ingestion, measured separately.
    """
    seen: dict[str, float] = {}
    deadline = time.time() + timeout
    records: dict[str, dict[str, Any]] = {}
    raw = ""
    while True:
        raw = docker.logs(ctx, "edge", since=since)
        records = audit_records(raw)
        now = time.time()
        for rid in request_ids:
            if rid in records and rid not in seen:
                seen[rid] = now
        if request_ids <= set(seen) or now > deadline:
            return records, seen, raw
        time.sleep(0.5)
