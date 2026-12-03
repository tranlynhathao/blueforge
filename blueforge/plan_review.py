"""Review a Terraform plan against the approved deployment.

Input: `terraform show -json blueforge.tfplan`. The plan JSON can contain the
alert e-mail address and the approved CIDRs, so it stays on the operator's
machine (git-ignored) and this review prints only rule results.

The review fails when the plan
  - creates a resource type outside the approved inventory (for example a NAT
    gateway, load balancer, Elastic IP or database),
  - deletes or replaces anything (first apply: create only; later: updates
    are allowed only with --allow-update),
  - opens an ingress rule other than TCP 443 from an approved CIDR,
  - uses an instance type other than t3a.small / t3.small, or another region
    or account than the environment file names,
  - leaves a taggable resource without Project=blueforge.
"""

from __future__ import annotations

from typing import Any

APPROVED_TYPES = {
    "aws_cloudtrail", "aws_cloudwatch_event_rule", "aws_cloudwatch_event_target", "aws_cloudwatch_log_group",
    "aws_cloudwatch_log_metric_filter", "aws_cloudwatch_log_resource_policy", "aws_cloudwatch_metric_alarm",
    "aws_default_security_group", "aws_iam_instance_profile", "aws_iam_openid_connect_provider",
    "aws_iam_role_policy_attachment", "aws_iam_role_policy", "aws_iam_role", "aws_instance",
    "aws_internet_gateway", "aws_kms_alias", "aws_kms_key", "aws_route_table_association", "aws_route_table",
    "aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_ownership_controls", "aws_s3_bucket_policy",
    "aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration",
    "aws_s3_bucket_versioning", "aws_s3_bucket", "aws_security_group", "aws_sns_topic_policy",
    "aws_sns_topic_subscription", "aws_sns_topic", "aws_sqs_queue_policy", "aws_sqs_queue", "aws_subnet",
    "aws_vpc_security_group_egress_rule", "aws_vpc_security_group_ingress_rule", "aws_vpc",
}  # fmt: skip
INSTANCE_TYPES = {"t3a.small", "t3.small"}
# Types whose plan "after" carries tags_all from the provider's default_tags.
UNTAGGABLE = {
    "aws_cloudwatch_event_target", "aws_cloudwatch_log_metric_filter", "aws_cloudwatch_log_resource_policy",
    "aws_iam_role_policy", "aws_iam_role_policy_attachment", "aws_kms_alias", "aws_route_table_association",
    "aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_ownership_controls", "aws_s3_bucket_policy",
    "aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration",
    "aws_s3_bucket_versioning", "aws_sns_topic_policy", "aws_sns_topic_subscription", "aws_sqs_queue_policy",
}  # fmt: skip


def review(plan: dict[str, Any], *, account_id: str, region: str, cidrs: list[str], allow_update: bool = False):
    """Return (results, counts); each result is (rule, ok, detail)."""
    results: list[tuple[str, bool, str]] = []
    changes = [c for c in plan.get("resource_changes", []) if c.get("mode") == "managed"]
    counts: dict[str, int] = {}
    for c in changes:
        key = "+".join(c["change"]["actions"])
        counts[key] = counts.get(key, 0) + 1

    def rule(name: str, bad: list[str]) -> None:
        results.append((name, not bad, "; ".join(bad[:10]) if bad else "ok"))

    rule(
        "only approved resource types",
        [f"{c['address']} ({c['type']})" for c in changes if c["type"] not in APPROVED_TYPES],
    )
    allowed_actions = {("create",), ("no-op",)} | ({("update",)} if allow_update else set())
    rule(
        "no delete or replace" + ("" if allow_update else ", no update"),
        [
            f"{c['address']}: {'+'.join(c['change']['actions'])}"
            for c in changes
            if tuple(c["change"]["actions"]) not in allowed_actions
        ],
    )
    bad = []
    for c in changes:
        after = c["change"].get("after") or {}
        if c["type"] == "aws_vpc_security_group_ingress_rule":
            if (after.get("ip_protocol"), after.get("from_port"), after.get("to_port")) != ("tcp", 443, 443):
                bad.append(
                    f"{c['address']}: {after.get('ip_protocol')} {after.get('from_port')}-{after.get('to_port')}"
                )
            if after.get("cidr_ipv4") not in cidrs or after.get("cidr_ipv6"):
                bad.append(f"{c['address']}: source not an approved CIDR")
        if c["type"] == "aws_security_group" and after.get("ingress"):
            bad.append(f"{c['address']}: inline ingress rules")
        if c["type"] == "aws_default_security_group" and (after.get("ingress") or after.get("egress")):
            bad.append(f"{c['address']}: default group keeps rules")
    rule("ingress only TCP 443 from approved CIDRs", bad)
    rule(
        "instance type t3a.small or t3.small, IMDSv2 required, no key pair",
        [
            f"{c['address']}: {c['change']['after'].get('instance_type')}"
            for c in changes
            if c["type"] == "aws_instance"
            and (
                c["change"]["after"].get("instance_type") not in INSTANCE_TYPES
                or (c["change"]["after"].get("metadata_options") or [{}])[0].get("http_tokens") != "required"
                or c["change"]["after"].get("key_name")
            )
        ],
    )
    provider = (plan.get("configuration") or {}).get("provider_config", {}).get("aws", {}).get("expressions", {})
    variables = plan.get("variables") or {}
    rule(
        "account and region match the environment",
        [
            f"{k}: plan has {v!r}"
            for k, v, want in (
                ("account_id", (variables.get("account_id") or {}).get("value"), account_id),
                ("region", (variables.get("region") or {}).get("value"), region),
            )
            if v != want
        ]
        + ([] if provider.get("allowed_account_ids") else ["provider has no allowed_account_ids"]),
    )
    rule(
        "taggable resources carry Project=blueforge",
        [
            c["address"]
            for c in changes
            if c["type"] not in UNTAGGABLE
            and "create" in c["change"]["actions"]
            and ((c["change"].get("after") or {}).get("tags_all") or {}).get("Project") != "blueforge"
            and "tags_all" in (c["change"].get("after") or {})
        ],
    )
    return results, counts
