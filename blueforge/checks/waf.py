"""WAF behaviour: a legitimate corpus must pass, an attack corpus must be
blocked, and every block must be explained by an audit record."""

from __future__ import annotations

import datetime as dt
import secrets
from pathlib import Path
from typing import Any

import yaml

from .. import waflog
from ..httpclient import EdgeClient
from ..model import CheckOutcome
from ..spec import ParamSpec, SpecError
from . import REPO_PATH, Check, register, require_match

_ENTRY_KEYS = {
    "name",
    "method",
    "path",
    "actor",
    "body",
    "expect_status",
    "category",
    "expect_rules",
    "idempotency_key",
    "note",
    "headers",
}


def load_corpus(path: Path) -> dict[str, list[dict[str, Any]]]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if (
        not isinstance(doc, dict)
        or not isinstance(doc.get("legitimate"), list)
        or not isinstance(doc.get("attacks"), list)
    ):
        raise SpecError(f"{path}: corpus needs 'legitimate' and 'attacks' lists")
    for section in ("legitimate", "attacks"):
        names = set()
        for e in doc[section]:
            if not isinstance(e, dict) or set(e) - _ENTRY_KEYS or not {"name", "method", "path"} <= set(e):
                raise SpecError(f"{path}: malformed {section} entry {e!r:.80}")
            if e["name"] in names:
                raise SpecError(f"{path}: duplicate entry name {e['name']}")
            names.add(e["name"])
    return doc


def send_entry(client: EdgeClient, e: dict[str, Any], tag: str):
    headers = dict(e.get("headers") or {})
    if e.get("idempotency_key") == "auto":
        headers["Idempotency-Key"] = f"waf-{tag}-{secrets.token_hex(8)}"
    return client.request(
        e["method"],
        e["path"],
        actor=e.get("actor"),
        body=e.get("body"),
        headers=headers,
        user_agent=f"blueforge-verify/0.1 (corpus {tag})",
    )


@register
class WafCorpus(Check):
    type = "waf_corpus"
    params = ParamSpec(required={"corpus": str}, optional={"log_wait_seconds": int})

    def validate_values(self, where, params):
        require_match(where, REPO_PATH, params["corpus"], "corpus path")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        corpus = load_corpus(ctx.repo_root / control.params["corpus"])
        client = EdgeClient(ctx)
        since = (dt.datetime.now(dt.UTC) - dt.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        tag = secrets.token_hex(3)
        sent: list[tuple[str, dict[str, Any], Any]] = []
        for section in ("legitimate", "attacks"):
            for e in corpus[section]:
                sent.append((section, e, send_entry(client, e, tag)))

        blocked_ids = {r.request_id for s, _, r in sent if r.status == 403}
        records, _, _ = waflog.wait_for_audit(
            ctx, blocked_ids, since, timeout=control.params.get("log_wait_seconds", 20)
        )
        rows = []
        for section, e, r in sent:
            rec = records.get(r.request_id)
            rule_ids = sorted({x["rule_id"] for x in rec["rules"] if x["rule_id"]}) if rec else []
            row = {
                "section": section,
                "name": e["name"],
                "category": e.get("category"),
                **r.summary(),
                "rule_ids": rule_ids,
            }
            if section == "legitimate":
                want = e.get("expect_status", 200)
                want = want if isinstance(want, list) else [want]
                ok = r.status in want
                row["verdict"] = "ok" if ok else ("FALSE_POSITIVE" if r.status == 403 else "unexpected_status")
                out.observe(
                    f"legit {e['name']}", ok, want, r.status if not rule_ids else f"{r.status} rules={rule_ids}"
                )
            else:
                explained = r.status == 403 and rec is not None and bool(rule_ids)
                prefixes = e.get("expect_rules") or []
                family_ok = not prefixes or any(rid.startswith(tuple(prefixes)) for rid in rule_ids)
                ok = explained and family_ok
                row["verdict"] = "blocked" if ok else ("MISSED" if r.status != 403 else "blocked_unexplained")
                out.observe(
                    f"attack {e['name']}", ok, f"403 with rule {prefixes or 'any'}", f"{r.status} rules={rule_ids}"
                )
            rows.append(row)
        fp = [r["name"] for r in rows if r["verdict"] == "FALSE_POSITIVE"]
        missed = [r["name"] for r in rows if r["verdict"] in ("MISSED", "blocked_unexplained")]
        out.summary = (
            f"{sum(1 for r in rows if r['section'] == 'legitimate')} legitimate, "
            f"{sum(1 for r in rows if r['section'] == 'attacks')} attack requests; "
            f"false positives: {fp or 'none'}; missed: {missed or 'none'}"
        )
        out.evidence.append(store.write(control.id, "corpus-results.json", rows))
        out.evidence.append(
            store.write(
                control.id,
                "waf-audit-records.json",
                {rid: records[rid] for rid in sorted(blocked_ids) if rid in records},
            )
        )
        return out
