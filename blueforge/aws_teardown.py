"""Post-destroy verification: look for BlueForge resources that are still in
the lab account after `terraform destroy`.

Read-only. Every lookup is restricted to BlueForge names, prefixes or the
Project=blueforge tag, so nothing else in the account is inspected beyond the
listing calls themselves. The result is a list of findings; an empty list
means nothing was found by these lookups, which is necessary but not
sufficient: the billing console is checked as well (docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md).
"""

from __future__ import annotations

from typing import Any

from .checks.aws import client

TAG = {"Name": "tag:Project", "Values": ["blueforge"]}
PREFIX = "blueforge"


def find_leftovers(ctx) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def add(kind: str, ident: str, billable: bool, note: str = "") -> None:
        found.append({"kind": kind, "id": ident, "billable": billable, "note": note})

    ec2 = client(ctx, "ec2")
    for r in ec2.describe_instances(Filters=[TAG])["Reservations"]:
        for i in r["Instances"]:
            if i["State"]["Name"] != "terminated":
                add("ec2-instance", i["InstanceId"], True, i["State"]["Name"])
    for v in ec2.describe_volumes(Filters=[TAG])["Volumes"]:
        add("ebs-volume", v["VolumeId"], True, v["State"])
    for a in ec2.describe_addresses(Filters=[TAG])["Addresses"]:
        add("elastic-ip", a.get("AllocationId", a.get("PublicIp", "?")), True)
    for s in ec2.describe_snapshots(OwnerIds=["self"], Filters=[TAG])["Snapshots"]:
        add("ebs-snapshot", s["SnapshotId"], True)
    for v in ec2.describe_vpcs(Filters=[TAG])["Vpcs"]:
        add("vpc", v["VpcId"], False)
    for g in ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": [f"{PREFIX}-*"]}])[
        "SecurityGroups"
    ]:
        add("security-group", g["GroupId"], False, g["GroupName"])

    for b in client(ctx, "s3").list_buckets().get("Buckets", []):
        if b["Name"].startswith(f"{PREFIX}-"):
            add("s3-bucket", b["Name"], True)

    logs = client(ctx, "logs")
    for g in logs.describe_log_groups(logGroupNamePrefix=f"/{PREFIX}").get("logGroups", []):
        add("log-group", g["logGroupName"], True, f"{g.get('storedBytes', 0)} bytes stored")

    kms = client(ctx, "kms")
    for a in kms.list_aliases().get("Aliases", []):
        if a["AliasName"] == f"alias/{PREFIX}" and a.get("TargetKeyId"):
            state = kms.describe_key(KeyId=a["TargetKeyId"])["KeyMetadata"]["KeyState"]
            add("kms-key", a["TargetKeyId"], state != "PendingDeletion", state)

    for t in client(ctx, "sns").list_topics().get("Topics", []):
        if t["TopicArn"].rsplit(":", 1)[-1].startswith(f"{PREFIX}-"):
            add("sns-topic", t["TopicArn"].rsplit(":", 1)[-1], False)
    for q in client(ctx, "sqs").list_queues(QueueNamePrefix=f"{PREFIX}-").get("QueueUrls", []):
        add("sqs-queue", q.rsplit("/", 1)[-1], False)
    for t in client(ctx, "cloudtrail").describe_trails(includeShadowTrails=False).get("trailList", []):
        if t["Name"] == PREFIX:
            add("cloudtrail-trail", t["Name"], False, "management events: first copy free")
    for r in client(ctx, "events").list_rules(NamePrefix=f"{PREFIX}-").get("Rules", []):
        add("eventbridge-rule", r["Name"], False)
    for a in client(ctx, "cloudwatch").describe_alarms(AlarmNamePrefix=f"{PREFIX}-").get("MetricAlarms", []):
        add("cloudwatch-alarm", a["AlarmName"], True)
    iam = client(ctx, "iam")
    for role in (f"{PREFIX}-runtime", f"{PREFIX}-verifier"):
        try:
            iam.get_role(RoleName=role)
            add("iam-role", role, False)
        except iam.exceptions.NoSuchEntityException:
            pass
    return found


def blocking(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Everything except a KMS key in PendingDeletion, which AWS does not bill
    and which deletes itself at the end of the waiting period."""
    return [f for f in found if not (f["kind"] == "kms-key" and f["note"] == "PendingDeletion")]
