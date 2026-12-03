"""Drill C: controlled change to the canary security group.

The only change this drill makes is one ingress rule on the canary group
(TCP port 9 from 192.0.2.0/32, an RFC 5737 documentation address that is
never routed), which it removes again. The drill refuses to run unless the
canary group exists, carries the canary tag, has no rules and is attached to
no network interface, so a public workload can never be affected.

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
    tl.add("actor", caller_role(actor) or actor.rsplit(":", 1)[-1])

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

    # drain stale messages so only this drill's alert is counted
    while sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages"):
        pass

    # ---- the change
    t0 = time.time()
    resp = ec2.authorize_security_group_ingress(
        GroupId=gid,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": DRILL_PORT,
                "ToPort": DRILL_PORT,
                "IpRanges": [{"CidrIp": DRILL_CIDR, "Description": f"blueforge drill {store.run_id}"}],
            }
        ],
    )
    rule_ids = [r["SecurityGroupRuleId"] for r in resp.get("SecurityGroupRules", [])]
    tl.add("change", f"authorized tcp/{DRILL_PORT} from {DRILL_CIDR} on canary ({len(rule_ids)} rule)")

    seen: dict[str, Any] = {}
    try:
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
                    if detail.get("requestParameters", {}).get("groupId") == gid:
                        seen["cloudtrail"] = {
                            "event_time": _epoch(e["EventTime"]),
                            "seen_after_s": round(time.time() - t0, 1),
                            "event_id": e["EventId"],
                            "actor_arn": detail.get("userIdentity", {}).get("arn"),
                            "source_ip": detail.get("sourceIPAddress"),
                        }
                        tl.add("cloudtrail", f"event visible after {seen['cloudtrail']['seen_after_s']} s")
                        break
            if "eventbridge" not in seen:
                found = logs.filter_log_events(
                    logGroupName=events_group, startTime=int((t0 - 60) * 1000), filterPattern=f'"{gid}"', limit=10
                )
                for e in found.get("events", []):
                    body = json.loads(e["message"])
                    if body.get("detail", {}).get("eventName") == "AuthorizeSecurityGroupIngress":
                        seen["eventbridge"] = {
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
                    if gid in text and "AuthorizeSecurityGroupIngress" in text:
                        seen["notification"] = {
                            "sns_sent_at": int(m["Attributes"]["SentTimestamp"]) / 1000,
                            "seen_after_s": round(time.time() - t0, 1),
                            "channel": "SNS -> SQS drill subscription",
                        }
                        tl.add("notification", f"SNS alert received after {seen['notification']['seen_after_s']} s")
                    sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            if len(seen) < 3:
                time.sleep(10)
    finally:
        # ---- remediation always runs, even if detection timed out
        if rule_ids:
            ec2.revoke_security_group_ingress(GroupId=gid, SecurityGroupRuleIds=rule_ids)
        t_fix = time.time()
        tl.add("remediation", "drill rule revoked")
        after = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
        restored = not after.get("IpPermissions")
        tl.add("verify-restored", "canary has no ingress rules" if restored else "canary still has rules")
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
        ct_ev.get("actor_arn") == actor,
        "drill caller",
        (ct_ev.get("actor_arn") or "none").rsplit("/", 1)[-1],
    )
    out.observe("canary restored to no rules", restored, "no rules", "restored" if restored else "not restored")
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
