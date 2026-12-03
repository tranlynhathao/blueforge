"""Drill C: controlled change to the canary security group.

The only change this drill makes is one ingress rule on the canary group
(TCP port 9 from 192.0.2.0/32, an RFC 5737 documentation address that is
never routed), which it removes again. The drill refuses to run unless the
canary group exists, carries the canary tag, has no rules and is attached to
no network interface, and checks this again immediately before the change.
The change is made inside try/finally; cleanup revokes whatever ingress the
canary then has (it had none), retries, and verifies the group is empty.
NET-101 also fails while the canary has any rule, because Terraform ignores
the canary's rules so as not to fight the drill.

Every stage is matched on a marker that contains the run ID (the rule's
description), and all three must report the same CloudTrail event ID, so a
late alert from an earlier run is not counted. The caller's source address
is not recorded, only whether it lies in an approved CIDR.

Measured, each against the time the change was made (t0):
  - CloudTrail: the AuthorizeSecurityGroupIngress event is visible through
    LookupEvents (eventTime and when the runner first saw it)
  - EventBridge: the DET-CLOUD-001 rule delivered the event to its CloudWatch
    Logs target (/blueforge/events)
  - Notification: SNS delivered the alert to the drill's SQS subscription.
    E-mail delivery to the owner is confirmed separately, not assumed.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import time
from typing import Any

from .checks.aws import aws_cfg, caller_role, client, identity, lab_groups
from .evidence import EvidenceStore
from .model import CheckOutcome, CheckPrerequisiteMissing

DRILL_CIDR = "192.0.2.0/32"  # RFC 5737 TEST-NET-1
DRILL_PORT = 9  # discard


def _epoch(t: Any) -> float:
    return t.timestamp() if isinstance(t, dt.datetime) else float(t)


def _event_id(text: str) -> str | None:
    """CloudTrail eventID inside an EventBridge event, raw or wrapped in an SNS envelope."""
    try:
        body = json.loads(text)
        if isinstance(body, dict) and isinstance(body.get("Message"), str):
            body = json.loads(body["Message"])
        return (body.get("detail") or {}).get("eventID")
    except (ValueError, AttributeError):
        return None


def _error_code(text: str) -> str | None:
    """errorCode of the CloudTrail call inside an EventBridge event, raw or
    wrapped in an SNS envelope; unparseable text counts as an error."""
    try:
        body = json.loads(text)
        if isinstance(body, dict) and isinstance(body.get("Message"), str):
            body = json.loads(body["Message"])
        return (body.get("detail") or {}).get("errorCode")
    except (ValueError, AttributeError):
        return "unparseable"


def _in_cidrs(ip: str | None, cidrs: list[str]) -> bool | None:
    try:
        return any(ipaddress.ip_address(ip) in ipaddress.ip_network(c, strict=False) for c in cidrs)
    except (TypeError, ValueError):
        return None


def _isolated(ec2, gid: str) -> tuple[list[str], list]:
    enis = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [gid]}])["NetworkInterfaces"]
    group = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
    return [e["NetworkInterfaceId"] for e in enis], group.get("IpPermissions", [])


def drill_cloud_change(ctx, store: EvidenceStore, tl, out: CheckOutcome) -> dict[str, Any]:
    cfg = aws_cfg(ctx)
    drill_cfg = cfg.get("drill") or {}
    canary_name = drill_cfg.get("canary_group", "blueforge-canary")
    events_group = drill_cfg.get("events_log_group", "/blueforge/events")
    queue_url = drill_cfg.get("alert_queue_url")
    timeout = int(drill_cfg.get("timeout_seconds", 900))
    if not queue_url:
        raise CheckPrerequisiteMissing(
            "aws.drill.alert_queue_url not configured (terraform output drill_alert_queue_url)"
        )

    ec2, ct, logs, sqs = client(ctx, "ec2"), client(ctx, "cloudtrail"), client(ctx, "logs"), client(ctx, "sqs")
    actor = identity(ctx)["Arn"]
    tl.add("actor", caller_role(actor) or "not an assumed role")

    # ---- preconditions: the canary is isolated and clean
    canary = lab_groups(ctx).get(canary_name)
    if not canary:
        raise RuntimeError(f"canary group {canary_name} not found")
    gid = canary["GroupId"]
    tags = {t["Key"]: t["Value"] for t in canary.get("Tags", [])}
    enis = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [gid]}])["NetworkInterfaces"]
    pre = {
        "group_id": gid,
        "tags": tags,
        "ingress": canary.get("IpPermissions", []),
        "attached_enis": [e["NetworkInterfaceId"] for e in enis],
    }
    store.write("DRILL-CLOUD-CHANGE", "precondition.json", pre)
    if tags.get("Purpose") != "detection-drill" or enis or canary.get("IpPermissions"):
        raise RuntimeError("canary precondition failed (tag, attachment or existing rules); refusing to change it")
    out.observe("canary isolated before the drill", True, "no rules, no attachments", "ok")

    # drain stale messages (bounded); every stage is also matched on this run's marker
    for _ in range(50):
        if not sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages"):
            break
    marker = f"blueforge drill {store.run_id}"

    # re-check right before the change: nothing may have been attached meanwhile
    enis_now, rules_now = _isolated(ec2, gid)
    if enis_now or rules_now:
        raise RuntimeError("canary changed before the drill (attachment or rules); refusing to change it")

    seen: dict[str, Any] = {}
    t0 = time.time()
    try:
        # ---- the change (inside try: a lost response or an interrupt still reaches cleanup)
        ec2.authorize_security_group_ingress(
            GroupId=gid,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": DRILL_PORT,
                    "ToPort": DRILL_PORT,
                    "IpRanges": [{"CidrIp": DRILL_CIDR, "Description": marker}],
                }
            ],
        )
        tl.add("change", f"authorized tcp/{DRILL_PORT} from {DRILL_CIDR} on canary")
        deadline = t0 + timeout
        while time.time() < deadline and len(seen) < 3:
            if "cloudtrail" not in seen:
                ev = ct.lookup_events(
                    LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "AuthorizeSecurityGroupIngress"}],
                    StartTime=dt.datetime.fromtimestamp(t0 - 60, dt.UTC),
                    MaxResults=20,
                )["Events"]
                for e in ev:
                    detail = json.loads(e["CloudTrailEvent"])
                    if (
                        detail.get("requestParameters", {}).get("groupId") == gid
                        and marker in e["CloudTrailEvent"]
                        and not detail.get("errorCode")
                    ):
                        seen["cloudtrail"] = {
                            "event_time": _epoch(e["EventTime"]),
                            "seen_after_s": round(time.time() - t0, 1),
                            "event_id": e["EventId"],
                            # the session name in the ARN is the signed-in user:
                            # only the role and whether it is the drill caller are kept
                            "actor_is_drill_caller": detail.get("userIdentity", {}).get("arn") == actor,
                            "actor_role": caller_role(detail.get("userIdentity", {}).get("arn") or ""),
                            # the caller's address is not recorded, only whether it is approved
                            "source_ip_in_approved_cidrs": _in_cidrs(
                                detail.get("sourceIPAddress"), cfg.get("allowed_https_cidrs") or []
                            ),
                        }
                        tl.add("cloudtrail", f"event visible after {seen['cloudtrail']['seen_after_s']} s")
                        break
            if "eventbridge" not in seen:
                found = logs.filter_log_events(
                    logGroupName=events_group, startTime=int((t0 - 60) * 1000), filterPattern=f'"{gid}"', limit=10
                )
                for e in found.get("events", []):
                    body = json.loads(e["message"])
                    if (
                        body.get("detail", {}).get("eventName") == "AuthorizeSecurityGroupIngress"
                        and not body.get("detail", {}).get("errorCode")
                        and marker in e["message"]
                    ):
                        seen["eventbridge"] = {
                            "event_id": _event_id(e["message"]),
                            "ingested_at": e["ingestionTime"] / 1000,
                            "seen_after_s": round(time.time() - t0, 1),
                            "rule_matched": body.get("resources"),
                        }
                        tl.add(
                            "eventbridge",
                            f"rule target received the event after {seen['eventbridge']['seen_after_s']} s",
                        )
                        break
            if "notification" not in seen:
                for m in sqs.receive_message(
                    QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5, AttributeNames=["SentTimestamp"]
                ).get("Messages", []):
                    text = m["Body"]
                    # a failed call with this marker (a retried request) is
                    # not the change: neither counted nor consumed
                    if (
                        gid in text
                        and "AuthorizeSecurityGroupIngress" in text
                        and marker in text
                        and not _error_code(text)
                    ):
                        seen["notification"] = {
                            "event_id": _event_id(text),
                            "sns_sent_at": int(m["Attributes"]["SentTimestamp"]) / 1000,
                            "seen_after_s": round(time.time() - t0, 1),
                            "channel": "SNS -> SQS drill subscription",
                        }
                        tl.add("notification", f"SNS alert received after {seen['notification']['seen_after_s']} s")
                        # only the drill's own alert is consumed; any other
                        # alert stays in the queue for whoever reads it
                        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            if len(seen) < 3:
                time.sleep(10)
    finally:
        # ---- remediation always runs, even if detection timed out or the
        # authorize response was lost: revoke the rules that carry this run's
        # marker as their description (only the drill creates those), with
        # bounded retries, then verify. Rules anyone else added are left alone
        # and reported; NET-101 fails on them.
        restored, after, others = False, {}, []
        for attempt in range(3):
            try:
                rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [gid]}])
                ingress = [r for r in rules["SecurityGroupRules"] if not r.get("IsEgress")]
                ids = [r["SecurityGroupRuleId"] for r in ingress if r.get("Description") == marker]
                others = [r["SecurityGroupRuleId"] for r in ingress if r.get("Description") != marker]
                if ids:
                    ec2.revoke_security_group_ingress(GroupId=gid, SecurityGroupRuleIds=ids)
                after = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
                restored = not any(
                    rng.get("Description") == marker
                    for perm in after.get("IpPermissions", [])
                    for rng in perm.get("IpRanges", [])
                )
            except Exception as exc:  # noqa: BLE001 - keep retrying cleanup, report below
                tl.add("remediation-error", type(exc).__name__)
            if restored:
                break
            time.sleep(2 * (attempt + 1))
        t_fix = time.time()
        tl.add("remediation", "drill rule revoked" if restored else "drill rule NOT revoked")
        tl.add(
            "verify-restored",
            ("canary has no drill rule" if restored else "canary still has the drill rule")
            + (f"; {len(others)} rule(s) not created by this drill left in place" if others else ""),
        )
        store.write("DRILL-CLOUD-CHANGE", "postcondition.json", {"ingress": after.get("IpPermissions", [])})

    for stage in ("cloudtrail", "eventbridge", "notification"):
        s = seen.get(stage)
        out.observe(
            f"{stage} observed",
            s is not None,
            f"within {timeout} s",
            f"after {s['seen_after_s']} s" if s else "not observed",
        )
    ct_ev = seen.get("cloudtrail") or {}
    out.observe(
        "actor attributed in CloudTrail",
        ct_ev.get("actor_is_drill_caller") is True,
        f"drill caller ({caller_role(actor) or 'not a role'})",
        ct_ev.get("actor_role") or "none",
    )
    out.observe(
        "drill rule removed from the canary", restored, "no drill rule", "removed" if restored else "still present"
    )
    out.observe(
        "canary has no other ingress rules",
        not others,
        "none",
        f"{len(others)} rule(s) left in place" if others else "none",
    )
    ids = {k: (seen.get(k) or {}).get("event_id") for k in ("cloudtrail", "eventbridge", "notification")}
    out.observe(
        "all stages carry the same CloudTrail event",
        len(seen) == 3 and len(set(ids.values())) == 1 and None not in ids.values(),
        "one event ID across CloudTrail, EventBridge and SNS",
        "same" if len(set(ids.values())) == 1 else "differ or missing",
    )
    out.evidence.append(
        store.write(
            "DRILL-CLOUD-CHANGE",
            "detection.json",
            {"t0_epoch": round(t0, 3), "remediated_epoch": round(t_fix, 3), "stages": seen},
        )
    )
    return {
        "latency_seconds": {k: v["seen_after_s"] for k, v in seen.items()},
        "method": "measured by polling every 10 s; values are upper bounds within one polling interval",
        "email_delivery": "not verified by the runner; confirmed separately by the owner",
    }
