"""Post-destroy verification: look for BlueForge resources that are still in
the lab account after `terraform destroy`.

Read-only. Every lookup is restricted to BlueForge names, prefixes or the
Project=blueforge tag, so nothing else in the account is inspected beyond the
listing calls themselves. The result is a list of findings; an empty list
means nothing was found by these lookups, which is necessary but not
sufficient: the billing console is checked as well (docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md).

Two independent passes: named lookups per service (paginated), then a sweep
of every resource the Resource Groups Tagging API still lists with
Project=blueforge. The sweep finds what the named lookups miss, such as a
KMS key whose alias was deleted while the key stayed enabled.
"""

from __future__ import annotations

from typing import Any

from .checks.aws import client

TAG = {"Name": "tag:Project", "Values": ["blueforge"]}
PREFIX = "blueforge"


def _pages(cl, op: str, key: str, **kw) -> list[dict[str, Any]]:
    if cl.can_paginate(op):
        return [item for page in cl.get_paginator(op).paginate(**kw) for item in page.get(key, [])]
    return getattr(cl, op)(**kw).get(key, [])


def find_leftovers(ctx) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def add(kind: str, ident: str, billable: bool, note: str = "") -> None:
        found.append({"kind": kind, "id": ident, "billable": billable, "note": note})

    ec2 = client(ctx, "ec2")
    for r in _pages(ec2, "describe_instances", "Reservations", Filters=[TAG]):
        for i in r["Instances"]:
            if i["State"]["Name"] != "terminated":
                add("ec2-instance", i["InstanceId"], True, i["State"]["Name"])
    for v in _pages(ec2, "describe_volumes", "Volumes", Filters=[TAG]):
        add("ebs-volume", v["VolumeId"], True, v["State"])
    for a in ec2.describe_addresses(Filters=[TAG])["Addresses"]:
        add("elastic-ip", a.get("AllocationId", a.get("PublicIp", "?")), True)
    for s in _pages(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"], Filters=[TAG]):
        add("ebs-snapshot", s["SnapshotId"], True)
    for v in ec2.describe_vpcs(Filters=[TAG])["Vpcs"]:
        add("vpc", v["VpcId"], False)
    for g in _pages(
        ec2, "describe_security_groups", "SecurityGroups", Filters=[{"Name": "group-name", "Values": [f"{PREFIX}-*"]}]
    ):
        add("security-group", g["GroupId"], False, g["GroupName"])

    for b in client(ctx, "s3").list_buckets().get("Buckets", []):
        if b["Name"].startswith(f"{PREFIX}-"):
            add("s3-bucket", b["Name"], True)

    logs = client(ctx, "logs")
    for g in _pages(logs, "describe_log_groups", "logGroups", logGroupNamePrefix=f"/{PREFIX}"):
        add("log-group", g["logGroupName"], True, f"{g.get('storedBytes', 0)} bytes stored")

    kms = client(ctx, "kms")
    for a in _pages(kms, "list_aliases", "Aliases"):
        if a["AliasName"] == f"alias/{PREFIX}" and a.get("TargetKeyId"):
            state = kms.describe_key(KeyId=a["TargetKeyId"])["KeyMetadata"]["KeyState"]
            add("kms-key", a["TargetKeyId"], state != "PendingDeletion", state)

    for t in _pages(client(ctx, "sns"), "list_topics", "Topics"):
        if t["TopicArn"].rsplit(":", 1)[-1].startswith(f"{PREFIX}-"):
            add("sns-topic", t["TopicArn"].rsplit(":", 1)[-1], False)
    for q in client(ctx, "sqs").list_queues(QueueNamePrefix=f"{PREFIX}-").get("QueueUrls", []):
        add("sqs-queue", q.rsplit("/", 1)[-1], False)
    for t in client(ctx, "cloudtrail").describe_trails(includeShadowTrails=False).get("trailList", []):
        if t["Name"] == PREFIX:
            add("cloudtrail-trail", t["Name"], False, "management events: first copy free")
    for r in client(ctx, "events").list_rules(NamePrefix=f"{PREFIX}-").get("Rules", []):
        add("eventbridge-rule", r["Name"], False)
    for a in _pages(client(ctx, "cloudwatch"), "describe_alarms", "MetricAlarms", AlarmNamePrefix=f"{PREFIX}-"):
        add("cloudwatch-alarm", a["AlarmName"], True)
    iam = client(ctx, "iam")
    for role in (f"{PREFIX}-runtime", f"{PREFIX}-verifier"):
        try:
            iam.get_role(RoleName=role)
            add("iam-role", role, False)
        except iam.exceptions.NoSuchEntityException:
            pass
    try:
        iam.get_instance_profile(InstanceProfileName=f"{PREFIX}-runtime")
        add("iam-instance-profile", f"{PREFIX}-runtime", False)
    except iam.exceptions.NoSuchEntityException:
        pass
    for prov in iam.list_open_id_connect_providers().get("OpenIDConnectProviderList", []):
        if prov["Arn"].endswith("/token.actions.githubusercontent.com"):
            tags, marker = [], None
            while True:  # tags are paged: the Project tag may be on a later page
                page = iam.list_open_id_connect_provider_tags(
                    OpenIDConnectProviderArn=prov["Arn"], **({"Marker": marker} if marker else {})
                )
                tags += page.get("Tags", [])
                marker = page.get("Marker") if page.get("IsTruncated") else None
                if not marker:
                    break
            if {t["Key"]: t["Value"] for t in tags}.get("Project") == PREFIX:
                # created by this lab (default_tags): destroy should have removed it
                add("iam-oidc-provider-lab", "token.actions.githubusercontent.com", False, "carries Project=blueforge")
            else:
                add(
                    "iam-oidc-provider",
                    "token.actions.githubusercontent.com",
                    False,
                    "no Project=blueforge tag: predates the lab, left in place",
                )

    # independent sweep by tag
    seen = {f["id"] for f in found}
    tagging = client(ctx, "resourcegroupstaggingapi")
    for res in _pages(
        tagging, "get_resources", "ResourceTagMappingList", TagFilters=[{"Key": "Project", "Values": [PREFIX]}]
    ):
        arn = res["ResourceARN"]
        short = arn.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        if short in seen or arn in seen:
            continue
        if arn.split(":")[2] == "kms":
            state = kms.describe_key(KeyId=arn)["KeyMetadata"]["KeyState"]
            if state != "PendingDeletion":
                add("kms-key", short, True, f"{state}; found by tag only (alias gone)")
            continue
        add("tagged-resource", arn.split(":")[2] + ":" + short, True, "found by tag sweep; check whether it bills")
    return found


def blocking(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Everything except a KMS key in PendingDeletion, which AWS does not bill
    and which deletes itself at the end of the waiting period, and a GitHub
    OIDC provider without the lab's tag, which predates the lab (it is still
    listed). A provider the lab created and tagged blocks like any leftover."""
    return [
        f
        for f in found
        if not (f["kind"] == "kms-key" and f["note"] == "PendingDeletion") and f["kind"] != "iam-oidc-provider"
    ]
