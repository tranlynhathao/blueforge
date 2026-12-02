"""Detection checks: a rule must fire for its intended pattern and must stay
quiet for normal traffic from another actor."""

from __future__ import annotations

import datetime as dt
import json
import time

from .. import docker
from ..detect import evaluate, load_rules
from ..httpclient import EdgeClient
from ..model import CheckOutcome, CheckPrerequisiteMissing
from ..spec import ParamSpec, SpecError
from . import Check, register

_ACCOUNTS_FOREIGN = ["acc_alice01", "acc_bob01", "acc_zz9999", "acc_alice02", "acc_bob02", "acc_admin01"]


def generate_bola_probe(client: EdgeClient, attacker: str, legit: str, count: int):
    """Synthetic enumeration: the attacker requests accounts it does not own;
    a legitimate actor reads only its own account in the same window."""
    sent = []
    for i in range(count):
        target = _ACCOUNTS_FOREIGN[i % len(_ACCOUNTS_FOREIGN)]
        sent.append(("attacker", client.request("GET", f"/api/v1/accounts/{target}", actor=attacker)))
        sent.append(("legit", client.request("GET", f"/api/v1/accounts/acc_{legit}01", actor=legit)))
    return sent


@register
class DetectionRuleFires(Check):
    type = "detection_rule_fires"
    env_kinds = frozenset({"local"})
    params = ParamSpec(required={"rule": str, "attacker": str, "legit_actor": str, "requests": int})

    def validate_values(self, where, params):
        if not 1 <= params["requests"] <= 50:
            raise SpecError(f"{where}: requests must be 1..50 (bounded drill)")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        rules = load_rules(ctx.repo_root / "detections")
        rule = rules.get(control.params["rule"])
        if rule is None:
            raise CheckPrerequisiteMissing(f"rule {control.params['rule']} not found")
        p = control.params
        since = (dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sent = generate_bola_probe(EdgeClient(ctx), p["attacker"], p["legit_actor"], p["requests"])
        attacker_ids = {r.request_id for who, r in sent if who == "attacker"}
        out.observe(
            "attacker requests denied by the API",
            all(r.status == 404 for w, r in sent if w == "attacker"),
            404,
            sorted({r.status for w, r in sent if w == "attacker"}),
        )
        time.sleep(1.5)
        events = [
            e
            for e in docker.json_lines(docker.logs(ctx, "api", since=since))
            if e.get("request_id") in {r.request_id for _, r in sent}
        ]
        alerts = evaluate(rule, events)
        attacker_actor = f"usr_{p['attacker']}"
        hits = [a for a in alerts if a.get(rule.group_by) == attacker_actor]
        others = [a for a in alerts if a.get(rule.group_by) != attacker_actor]
        expect_fire = p["requests"] >= rule.threshold
        out.observe(
            f"{rule.id} fires for {attacker_actor}",
            bool(hits) == expect_fire,
            "alert" if expect_fire else "no alert",
            f"{len(hits)} alert(s)",
        )
        if hits:
            covered = set(hits[0]["request_ids"]) <= attacker_ids
            out.observe("alert cites only the attacker's request IDs", covered, True, covered)
        out.observe(f"{rule.id} silent for legitimate actor", not others, [], [a.get(rule.group_by) for a in others])
        out.evidence.append(
            store.write(control.id, "events.jsonl", "\n".join(json.dumps(e, sort_keys=True) for e in events))
        )
        out.evidence.append(store.write(control.id, "alerts.json", {"rule": rule.id, "alerts": alerts}))
        return out
