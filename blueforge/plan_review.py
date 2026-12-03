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
  - leaves a taggable resource without Project=blueforge (create or update),
  - configures anything other than the hashicorp/aws provider (aliases,
    modules, provisioners) or a provider not pinned to the approved account
    and region,
  - reads a data source outside a short read-only allowlist,
  - grants an identity policy wildcard, IAM-write, PassRole, STS or
    command-execution actions, or attaches a managed policy outside the
    allowlist,
  - leaves a security-sensitive value (rule source, port, tags) unknown until
    apply, opens egress beyond EXC-002 (TCP 443/80), or attaches any group
    other than the edge group to the instance,
  - plans any resource in another region (provider v6 per-resource `region`)
    or was produced with credentials for another account (the caller
    identity read during `terraform plan`),
  - gives a role inline or exclusive managed policies, or a trust policy
    other than the EC2 service or the GitHub OIDC provider with an exact
    audience and subject.

Data sources are read during `terraform plan`, before this review can run.
The allowlist therefore only proves which data sources the plan used. It
contains read-only AWS lookups and no provider that can run programs or fetch
URLs (external, http).
"""

from __future__ import annotations

import ipaddress
import json
import re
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
DATA_TYPES = {
    "aws_availability_zones", "aws_caller_identity", "aws_iam_policy_document", "aws_partition", "aws_region",
    "aws_ssm_parameter",
}  # fmt: skip
MANAGED_POLICIES = {"AmazonSSMManagedInstanceCore"}
# Allow-statements in identity policies (no principals) may not grant these.
DANGEROUS_ACTION = re.compile(
    r"^\*$|^[a-z0-9-]+:\*$|^iam:(?!(Get|List|SimulatePrincipalPolicy))|^sts:|^organizations:"
    r"|^ssm:(SendCommand|StartSession|ResumeSession|StartAutomationExecution|GetParameter|PutParameter"
    r"|CreateDocument|UpdateDocument)"
    r"|^kms:(Create|Put|Schedule|Disable|Delete|Update|ReplicateKey|CreateGrant)"
    r"|^ec2:(Authorize|Revoke|Run|Create|Delete|Modify|Attach|Associate|Replace)",
    re.I,
)
SENSITIVE_RULE_FIELDS = (
    "cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "ip_protocol", "prefix_list_id",
    "referenced_security_group_id",
)  # fmt: skip
EGRESS_TCP_PORTS = {443, 80}  # EXC-002
# Types whose plan "after" carries tags_all from the provider's default_tags.
UNTAGGABLE = {
    "aws_cloudwatch_event_target", "aws_cloudwatch_log_metric_filter", "aws_cloudwatch_log_resource_policy",
    "aws_iam_role_policy", "aws_iam_role_policy_attachment", "aws_kms_alias", "aws_route_table_association",
    "aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_ownership_controls", "aws_s3_bucket_policy",
    "aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration",
    "aws_s3_bucket_versioning", "aws_sns_topic_policy", "aws_sns_topic_subscription", "aws_sqs_queue_policy",
}  # fmt: skip


def _refs(expr: Any) -> list[str]:
    out: list[str] = []
    if isinstance(expr, dict):
        out += [r for r in expr.get("references", []) if isinstance(r, str)]
        for v in expr.values():
            if isinstance(v, dict | list):
                out += _refs(v)
    elif isinstance(expr, list):
        for v in expr:
            out += _refs(v)
    return out


def _statement_problems(where: str, statements: list[dict[str, Any]]) -> list[str]:
    bad = []
    for st in statements:
        if str(st.get("effect", st.get("Effect", "Allow"))).lower() == "deny":
            continue
        actions = st.get("actions", st.get("Action"))
        if isinstance(actions, str):
            actions = [actions]
        if not isinstance(actions, list):
            bad.append(f"{where}: actions not known at plan time")
            continue
        bad += [f"{where}: allows {a}" for a in actions if DANGEROUS_ACTION.search(str(a))]
    return bad


OIDC_HOST = "token.actions.githubusercontent.com"
# GitHub claims AWS supports as trust-policy condition keys, besides aud and
# sub (IAM User Guide, "Available keys for AWS OIDC federation", GitHub tab).
OIDC_EXTRA_CLAIMS = ("repository_id", "repository_owner_id", "ref", "job_workflow_ref", "actor_id")


def _const(expr: Any) -> Any:
    return expr.get("constant_value") if isinstance(expr, dict) else None


def _trust_problems(doc: dict[str, Any]) -> list[str]:
    """A role may be assumed only by the EC2 service, or through the GitHub
    OIDC provider with an exact audience, an exact subject, and otherwise only
    exact StringEquals conditions on GitHub claims; no value has a wildcard."""
    where, bad = doc["address"], []
    for st in (doc.get("expressions") or {}).get("statement") or []:
        if str(_const(st.get("effect")) or "Allow").lower() == "deny":
            continue
        actions = _const(st.get("actions")) or []
        for pr in st.get("principals") or []:
            kind, ids = _const(pr.get("type")), _const(pr.get("identifiers"))
            if kind == "Service" and ids == ["ec2.amazonaws.com"] and actions == ["sts:AssumeRole"]:
                continue
            if kind == "Federated" and actions == ["sts:AssumeRoleWithWebIdentity"]:
                conds = {
                    (_const(c.get("test")), _const(c.get("variable"))): c.get("values")
                    for c in st.get("condition") or []
                }
                aud = _const(conds.get(("StringEquals", f"{OIDC_HOST}:aud")))
                sub = conds.get(("StringEquals", f"{OIDC_HOST}:sub"))
                extra = [
                    k
                    for k in conds
                    if k not in {("StringEquals", f"{OIDC_HOST}:aud"), ("StringEquals", f"{OIDC_HOST}:sub")}
                ]
                unknown = [
                    k
                    for k in extra
                    if k[0] != "StringEquals" or k[1] not in {f"{OIDC_HOST}:{c}" for c in OIDC_EXTRA_CLAIMS}
                ]
                wild = any(
                    any("*" in str(v) or "?" in str(v) for v in (_const(vals) or []))
                    or (isinstance(_const(vals), list) and len(_const(vals)) != 1)
                    for k, vals in conds.items()
                    if k[1] != f"{OIDC_HOST}:aud"
                )
                if aud == ["sts.amazonaws.com"] and sub is not None and not wild and not unknown:
                    continue
                bad.append(
                    f"{where}: OIDC trust needs StringEquals aud=sts.amazonaws.com, an exact sub"
                    f" and only exact single-value GitHub claim conditions"
                )
                continue
            bad.append(f"{where}: trust principal {kind} {ids} for {actions}")
    return bad


def _config_problems(plan: dict[str, Any], account_id: str, region: str) -> dict[str, list[str]]:
    cfg = plan.get("configuration") or {}
    root = cfg.get("root_module") or {}
    resources = root.get("resources") or []
    provider_cfg = cfg.get("provider_config") or {}
    found: dict[str, list[str]] = {"provider": [], "data": [], "iam": [], "attach": []}

    for key, pc in provider_cfg.items():
        if key != "aws" or pc.get("alias"):
            found["provider"].append(f"provider {key} (only one unaliased aws provider)")
        full = pc.get("full_name", "registry.terraform.io/hashicorp/aws")
        if not full.endswith("hashicorp/aws"):
            found["provider"].append(f"provider {key} is {full}")
    aws = (provider_cfg.get("aws") or {}).get("expressions") or {}
    ids = aws.get("allowed_account_ids") or {}
    if "var.account_id" not in _refs(ids) and ids.get("constant_value") != [account_id]:
        found["provider"].append("allowed_account_ids is not the approved account")
    reg = aws.get("region") or {}
    if "var.region" not in _refs(reg) and reg.get("constant_value") != region:
        found["provider"].append("provider region is not the approved region")
    if root.get("module_calls"):
        found["provider"].append(f"module calls: {sorted(root['module_calls'])}")
    found["provider"] += [f"{r['address']}: provisioner" for r in resources if r.get("provisioners")]

    for r in resources:
        if r.get("mode") == "data" and r.get("type") not in DATA_TYPES:
            found["data"].append(f"{r['address']} ({r.get('type')})")
        if r.get("mode") == "data" and r.get("type") == "aws_ssm_parameter":
            name = ((r.get("expressions") or {}).get("name") or {}).get("constant_value")
            if not (isinstance(name, str) and name.startswith("/aws/service/")):
                found["data"].append(f"{r['address']}: only constant public /aws/service/ parameters")
        if r.get("mode") == "managed" and r.get("type") in ("aws_iam_role_policy", "aws_iam_policy"):
            refs = _refs((r.get("expressions") or {}).get("policy"))
            if not refs or not all(x.startswith("data.aws_iam_policy_document.") for x in refs):
                found["iam"].append(f"{r['address']}: policy not built from a reviewed policy document")
        if r.get("mode") == "data" and r.get("type") == "aws_iam_policy_document":
            statements = (r.get("expressions") or {}).get("statement") or []
            if any(st.get("principals") for st in statements):
                continue  # resource or trust policy; reviewed through its resource
            plain = []
            for st in statements:
                effect = (st.get("effect") or {}).get("constant_value", "Allow")
                actions = st.get("actions") or {}
                plain.append({"effect": effect, "actions": actions.get("constant_value", actions or None)})
            found["iam"] += _statement_problems(r["address"], plain)
        if r.get("mode") == "managed" and r.get("type") == "aws_iam_role":
            ex = r.get("expressions") or {}
            for key in ("inline_policy", "managed_policy_arns"):
                if key in ex:
                    found["iam"].append(f"{r['address']}: {key} on the role (use reviewed policy resources)")
            trust = [x for x in _refs(ex.get("assume_role_policy")) if x.startswith("data.aws_iam_policy_document.")]
            if not trust:
                found["iam"].append(f"{r['address']}: trust policy not built from a reviewed policy document")
            for ref in trust:
                name = ref.split(".")[2]
                docs = [d for d in resources if d.get("address") == f"data.aws_iam_policy_document.{name}"]
                for d in docs:
                    found["iam"] += _trust_problems(d)
        if r.get("type") == "aws_instance":
            ex = r.get("expressions") or {}
            for key in ("security_groups", "network_interface"):
                if key in ex:
                    found["attach"].append(f"{r['address']}: {key} configured")
            sg_refs = {x for x in _refs((r.get("expressions") or {}).get("vpc_security_group_ids")) if "." in x}
            other = {x for x in sg_refs if not x.startswith("aws_security_group.edge")}
            if other or not sg_refs:
                found["attach"].append(f"{r['address']}: groups {sorted(sg_refs) or 'not from configuration'}")
    return found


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
            if after.get("prefix_list_id") or after.get("referenced_security_group_id"):
                bad.append(f"{c['address']}: source is a prefix list or group")
        if c["type"] in ("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"):
            unknown = c["change"].get("after_unknown") or {}
            bad += [f"{c['address']}: {k} unknown until apply" for k in SENSITIVE_RULE_FIELDS if unknown.get(k)]
        if c["type"] == "aws_security_group" and after.get("egress"):
            bad.append(f"{c['address']}: inline egress rules")
        if c["type"] == "aws_security_group" and after.get("ingress"):
            bad.append(f"{c['address']}: inline ingress rules")
        if c["type"] == "aws_default_security_group" and (after.get("ingress") or after.get("egress")):
            bad.append(f"{c['address']}: default group keeps rules")
    world = []
    for cidr in cidrs:
        try:
            if ipaddress.ip_network(cidr, strict=False).prefixlen == 0:
                world.append(f"approved CIDR list contains {cidr}")
        except ValueError:
            world.append(f"invalid CIDR {cidr!r}")
    rule("ingress only TCP 443 from approved CIDRs", world + bad)
    rule(
        "egress only TCP 443/80 (EXC-002)",
        [
            f"{c['address']}: {(c['change'].get('after') or {}).get('ip_protocol')} "
            f"{(c['change'].get('after') or {}).get('from_port')}-{(c['change'].get('after') or {}).get('to_port')}"
            for c in changes
            if c["type"] == "aws_vpc_security_group_egress_rule"
            and not (
                (c["change"].get("after") or {}).get("ip_protocol") == "tcp"
                and (c["change"].get("after") or {}).get("from_port") in EGRESS_TCP_PORTS
                and (c["change"].get("after") or {}).get("to_port") == (c["change"].get("after") or {}).get("from_port")
            )
        ],
    )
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
            + (" (tags unknown until apply)" if (c["change"].get("after_unknown") or {}).get("tags_all") else "")
            for c in changes
            if c["type"] not in UNTAGGABLE
            and ({"create", "update"} & set(c["change"]["actions"]))
            and (
                (c["change"].get("after_unknown") or {}).get("tags_all")
                or ((c["change"].get("after") or {}).get("tags_all") or {}).get("Project") != "blueforge"
            )
        ],
    )
    prior = ((plan.get("prior_state") or {}).get("values") or {}).get("root_module") or {}
    caller = [r for r in prior.get("resources") or [] if r.get("type") == "aws_caller_identity"]
    effective = [
        f"credentials are for account {(r.get('values') or {}).get('account_id')!r}"
        for r in caller
        if (r.get("values") or {}).get("account_id") != account_id
    ]
    if not caller:
        effective.append("no caller identity read during plan (data.aws_caller_identity)")
    for c in changes:
        after, unknown = c["change"].get("after") or {}, c["change"].get("after_unknown") or {}
        if unknown.get("region"):
            effective.append(f"{c['address']}: region unknown until apply")
        elif "region" in after and after["region"] not in (None, region):
            effective.append(f"{c['address']}: region {after['region']}")
    rule("every resource in the approved region, credentials for the approved account", effective)
    found = _config_problems(plan, account_id, region)
    rule("only the hashicorp/aws provider, pinned to the approved account and region", found["provider"])
    rule("data sources only from the read-only allowlist", found["data"])
    iam = list(found["iam"])
    for c in changes:
        after = c["change"].get("after") or {}
        if c["type"] == "aws_iam_role_policy_attachment":
            arn = str(after.get("policy_arn") or "")
            if arn.rsplit("/", 1)[-1] not in MANAGED_POLICIES or ":iam::aws:policy/" not in arn:
                iam.append(f"{c['address']}: managed policy {arn or 'unknown'}")
        if c["type"] in ("aws_iam_role_policy", "aws_iam_policy") and not isinstance(after.get("policy"), str):
            if not (c["change"].get("after_unknown") or {}).get("policy"):
                iam.append(f"{c['address']}: no policy in the plan")
            # unknown until apply: covered by the configuration check above,
            # which requires a reviewed aws_iam_policy_document as its source
        if c["type"] in ("aws_iam_role_policy", "aws_iam_policy") and isinstance(after.get("policy"), str):
            try:
                doc = json.loads(after["policy"])
            except ValueError:
                iam.append(f"{c['address']}: policy is not JSON")
                continue
            sts = doc.get("Statement", [])
            iam += _statement_problems(c["address"], sts if isinstance(sts, list) else [sts])
        if c["type"] == "aws_iam_role":
            for key in ("inline_policy", "managed_policy_arns"):
                val = after.get(key)
                if val and not all(isinstance(v, dict) and not v.get("policy") for v in val if v):
                    iam.append(f"{c['address']}: {key} in the plan")
    rule("identity policies grant no wildcard, IAM-write, PassRole, STS or execution actions", iam)
    attach = list(found["attach"])
    for c in changes:
        if c["type"] != "aws_instance":
            continue
        after = c["change"].get("after") or {}
        ids = after.get("vpc_security_group_ids")
        if isinstance(ids, list) and len(ids) > 1:
            attach.append(f"{c['address']}: {len(ids)} security groups")
        if after.get("security_groups"):
            attach.append(f"{c['address']}: EC2-Classic style security_groups")
    rule("the instance uses only the edge security group", attach)
    return results, counts
