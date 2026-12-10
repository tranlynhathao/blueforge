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
    other than the EC2 service or the GitHub OIDC provider with exactly the
    conditions in infra/terraform/github-oidc.json,
  - lets a resource or trust policy name a principal other than an allowlisted
    AWS service, the approved account's root or that GitHub OIDC provider,
    or lets an identity policy use an action wildcard or apply anything but
    Describe/List metadata reads to every resource ("*"),
  - launches the instance with another instance profile, puts an ingress or
    egress rule on a group other than the edge group, leaves inline group
    rules unknown until apply, or makes the trail multi-region.

Policy documents that Terraform reads during plan are checked as the JSON
they render (prior_state); documents still unknown at plan time are checked
in the configuration, and any principal that the configuration alone cannot
prove (an account or federated principal) then fails.

Data sources are read during `terraform plan`, before this review can run.
The allowlist therefore only proves which data sources the plan used. It
contains read-only AWS lookups and no provider that can run programs or fetch
URLs (external, http).
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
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
    r"[*?]|^iam:(?!(Get|List|SimulatePrincipalPolicy))|^sts:|^organizations:"
    r"|^ssm:(SendCommand|StartSession|ResumeSession|StartAutomationExecution|GetParameter|PutParameter"
    r"|CreateDocument|UpdateDocument)"
    r"|^kms:(Create|Put|Schedule|Disable|Delete|Update|ReplicateKey|CreateGrant)"
    r"|^ec2:(Authorize|Revoke|Run|Create|Delete|Modify|Attach|Associate|Replace)",
    re.I,
)
# Allow statements in identity policies may apply only these to Resource "*".
ANY_RESOURCE_ACTION = re.compile(
    r"^[a-z0-9-]+:(Describe|List)[A-Za-z]+$|^cloudtrail:(GetTrailStatus|GetEventSelectors)$|^sns:GetTopicAttributes$"
)
LAB_NAME = "blueforge"  # local.name in infra/terraform
# Service principals that resource policies may name; the regional
# CloudWatch Logs principal logs.<region>.amazonaws.com is added per review.
SERVICE_PRINCIPALS = {
    "ec2.amazonaws.com", "cloudtrail.amazonaws.com", "events.amazonaws.com", "cloudwatch.amazonaws.com",
    "sns.amazonaws.com", "delivery.logs.amazonaws.com",
}  # fmt: skip
# Resource arguments that carry a policy; each must come from a reviewed
# aws_iam_policy_document.
POLICY_ARGUMENTS = {
    "aws_iam_role_policy": "policy", "aws_iam_policy": "policy", "aws_kms_key": "policy",
    "aws_sns_topic_policy": "policy", "aws_sns_topic": "policy", "aws_sqs_queue_policy": "policy",
    "aws_sqs_queue": "policy", "aws_s3_bucket_policy": "policy", "aws_s3_bucket": "policy",
    "aws_cloudwatch_log_resource_policy": "policy_document",
}  # fmt: skip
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


def _is_ref(ref: str, address: str) -> bool:
    """ref names exactly the resource at address (or one of its attributes),
    not another resource whose name merely starts the same way."""
    return ref == address or ref.startswith(address + ".")


def _resource_problem(resource: str, actions: list[Any], ctx: dict[str, Any]) -> str | None:
    """Identity-policy resources stay inside the lab: "*" only for metadata
    reads; any other ARN names this account or a lab bucket, and a wildcard
    may only follow a lab name and a separator (blueforge-*, /blueforge/x:*)."""
    if resource == "*":
        bad = [a for a in actions if not ANY_RESOURCE_ACTION.match(str(a))]
        return f"{', '.join(map(str, bad))} on every resource" if bad else None
    account, partition = ctx.get("account_id"), ctx.get("partition", "aws")
    fields = resource.split(":", 5)
    in_lab = (len(fields) == 6 and fields[0] == "arn" and fields[1] == partition and fields[4] == account) or (
        resource.startswith(f"arn:{partition}:s3:::{LAB_NAME}-")
    )
    first = min((i for i in (resource.find("*"), resource.find("?")) if i >= 0), default=-1)
    if not in_lab:
        return f"resource {resource} outside the lab"
    if first >= 0:
        head = resource[:first]
        if LAB_NAME not in head or head[-1:] not in ("-", "/", ":"):
            return f"wildcard resource {resource} not limited to the lab"
    return None


def _as_list(value: Any) -> list[Any] | None:
    if isinstance(value, str):
        return [value]
    return value if isinstance(value, list) else None


def _statement_problems(where: str, statements: list[dict[str, Any]], ctx: dict[str, Any]) -> list[str]:
    """Identity-policy statements, normalized to effect/actions/resources
    (None when not known at plan time) and not_keys (NotAction etc.)."""
    bad = []
    for st in statements:
        if str(st.get("effect") or "Allow").lower() == "deny":
            continue
        if st.get("not_keys"):
            bad.append(f"{where}: {', '.join(st['not_keys'])} in an Allow statement")
        actions = st.get("actions")
        if not isinstance(actions, list):
            bad.append(f"{where}: actions not known at plan time")
            continue
        bad += [f"{where}: allows {a}" for a in actions if DANGEROUS_ACTION.search(str(a))]
        for r in st.get("resources") or []:
            problem = _resource_problem(str(r), actions, ctx)
            if problem:
                bad.append(f"{where}: {problem}")
    return bad


def _config_statements(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for st in (doc.get("expressions") or {}).get("statement") or []:
        actions = st.get("actions") or {}
        resources = st.get("resources") or {}
        out.append(
            {
                "effect": (st.get("effect") or {}).get("constant_value", "Allow"),
                "actions": actions.get("constant_value", actions or None),
                # a reference (a lab ARN) is not "*"; only a constant can be
                "resources": resources.get("constant_value"),
                "not_keys": [k for k in ("not_actions", "not_resources", "not_principals") if st.get(k)],
            }
        )
    return out


def _json_statements(doc: dict[str, Any]) -> list[dict[str, Any]]:
    sts = doc.get("Statement", [])
    out = []
    for st in sts if isinstance(sts, list) else [sts]:
        out.append(
            {
                "effect": st.get("Effect", "Allow"),
                "actions": _as_list(st.get("Action")),
                "resources": _as_list(st.get("Resource")),
                "not_keys": [k for k in ("NotAction", "NotResource", "NotPrincipal") if k in st],
                "principal": st.get("Principal"),
                "condition": st.get("Condition"),
            }
        )
    return out


OIDC_HOST = "token.actions.githubusercontent.com"
# GitHub claims AWS supports as trust-policy condition keys, besides aud and
# sub (IAM User Guide, "Available keys for AWS OIDC federation", GitHub tab).
OIDC_EXTRA_CLAIMS = ("repository_id", "repository_owner_id", "ref", "job_workflow_ref", "actor_id")


def _const(expr: Any) -> Any:
    return expr.get("constant_value") if isinstance(expr, dict) else None


def _trust_problems(doc: dict[str, Any]) -> list[str]:
    """A role may be assumed only by the EC2 service, or through the GitHub
    OIDC provider with an exact audience, an exact subject and exact
    StringEquals conditions on every claim in OIDC_EXTRA_CLAIMS; no value has
    a wildcard. The values themselves are compared with github-oidc.json in
    the rendered policy (_principal_problems)."""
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
                missing = {f"{OIDC_HOST}:{c}" for c in OIDC_EXTRA_CLAIMS} - {k[1] for k in extra}
                if aud == ["sts.amazonaws.com"] and sub is not None and not wild and not unknown and not missing:
                    continue
                bad.append(
                    f"{where}: OIDC trust needs StringEquals aud=sts.amazonaws.com, an exact sub"
                    f" and exact single-value conditions on {', '.join(OIDC_EXTRA_CLAIMS)}"
                )
                continue
            bad.append(f"{where}: trust principal {kind} {ids} for {actions}")
    return bad


def expected_oidc_conditions(github: dict[str, str]) -> dict[str, str]:
    """The exact StringEquals block the verifier trust must render, from
    infra/terraform/github-oidc.json."""
    owner, name = github["repository"].split("/")
    return {
        f"{OIDC_HOST}:aud": "sts.amazonaws.com",
        f"{OIDC_HOST}:sub": f"repo:{owner}@{github['owner_id']}/{name}@{github['repository_id']}:ref:{github['ref']}",
        f"{OIDC_HOST}:repository_id": github["repository_id"],
        f"{OIDC_HOST}:repository_owner_id": github["owner_id"],
        f"{OIDC_HOST}:ref": github["ref"],
        f"{OIDC_HOST}:job_workflow_ref": f"{github['repository']}/{github['workflow_path']}@{github['ref']}",
        f"{OIDC_HOST}:actor_id": github["actor_id"],
    }


SOURCE_KEYS = {"aws:sourceaccount", "aws:sourcearn", "aws:sourceowner"}
# Plain single-value operators only: Not* inverts the grant, IfExists and the
# ForAllValues: set prefix are true when the request carries no such key.
SOURCE_OPS = {"stringequals", "stringlike", "arnequals", "arnlike"}


def _source_problems(where: str, cond: dict[str, Any], ctx: dict[str, Any]) -> list[str]:
    """Confused-deputy conditions on a service grant must name this account:
    an approved service acting for another account is not approved."""
    bad = []
    for op, block in cond.items():
        if not isinstance(block, dict):
            continue
        for key, vals in block.items():
            if key.lower() not in SOURCE_KEYS:
                continue
            if op.lower() not in SOURCE_OPS:
                bad.append(f"{where}: {op} on {key} does not limit the grant to this account")
                continue
            for v in _as_list(vals) or []:
                v = str(v)
                acct = v.split(":")[4] if v.startswith("arn:") and v.count(":") >= 5 else v
                if acct != ctx["account_id"] or "*" in v or "?" in v:
                    bad.append(f"{where}: {op} {key} {v} is not this account")
    return bad


def _principal_problems(where: str, st: dict[str, Any], ctx: dict[str, Any], *, trust: bool = False) -> list[str]:
    """One Allow statement of a rendered resource policy, or of a role trust
    policy (trust=True: only EC2 or the GitHub OIDC provider)."""
    principal = st.get("principal")
    if principal == "*" or not isinstance(principal, dict):
        return [f"{where}: Allow for principal {principal!r}"]
    bad = []
    services = {"ec2.amazonaws.com"} if trust else SERVICE_PRINCIPALS | {f"logs.{ctx['region']}.amazonaws.com"}
    if trust and "Service" in principal and st.get("actions") != ["sts:AssumeRole"]:
        bad.append(f"{where}: service trust for {st.get('actions')}")
    oidc_arn = f"arn:{ctx['partition']}:iam::{ctx['account_id']}:oidc-provider/{OIDC_HOST}"
    for kind, ids in principal.items():
        ids = _as_list(ids) or []
        if kind == "Service":
            bad += [f"{where}: service principal {i}" for i in ids if i not in services]
            bad += _source_problems(where, st.get("condition") or {}, ctx)
        elif kind == "AWS" and trust:
            bad.append(f"{where}: role trust for AWS principal {ids}")
        elif kind == "AWS":
            root = f"arn:{ctx['partition']}:iam::{ctx['account_id']}:root"
            bad += [f"{where}: AWS principal {i}" for i in ids if i != root]
        elif kind == "Federated":
            if ids != [oidc_arn] or st.get("actions") != ["sts:AssumeRoleWithWebIdentity"]:
                bad.append(f"{where}: federated principal {ids} for {st.get('actions')}")
            cond = st.get("condition") or {}
            got = {k: _as_list(v) for k, v in (cond.get("StringEquals") or {}).items()}
            want = {k: [v] for k, v in expected_oidc_conditions(ctx["github"]).items()} if ctx.get("github") else None
            if want is None:
                bad.append(f"{where}: no approved GitHub identity to compare the trust with")
            elif set(cond) != {"StringEquals"} or got != want:
                diff = sorted(set(got) ^ set(want) | {k for k in set(got) & set(want) if got[k] != want[k]})
                bad.append(f"{where}: OIDC conditions differ from github-oidc.json ({', '.join(diff) or 'operator'})")
        else:
            bad.append(f"{where}: principal type {kind}")
    return bad


def _config_principal_problems(doc: dict[str, Any]) -> list[str]:
    """A policy document not rendered at plan time: only constant, allowlisted
    service principals (or the regional CloudWatch Logs principal) can be
    proven from the configuration; anything else fails closed."""
    where, bad = doc["address"], []
    for st in (doc.get("expressions") or {}).get("statement") or []:
        if str((st.get("effect") or {}).get("constant_value", "Allow")).lower() == "deny":
            continue
        for pr in st.get("principals") or []:
            kind = (pr.get("type") or {}).get("constant_value")
            ids_expr = pr.get("identifiers") or {}
            ids = ids_expr.get("constant_value")
            if kind == "Service" and isinstance(ids, list) and set(ids) <= SERVICE_PRINCIPALS:
                continue
            if kind == "Service" and ids is None and set(_refs(ids_expr)) <= {"var.region"} and _refs(ids_expr):
                continue
            bad.append(f"{where}: {kind} principal not known at plan time")
    return bad


# Values an unrendered policy may be built from. The three locals are checked
# against their definitions in the source (source_problems); var.account_id
# and var.region are compared with the environment by review().
LAB_VALUE_REFS = {"var.account_id", "var.region", "local.account_id", "local.partition", "local.name"}
LAB_LOCALS = {
    "name": f'"{LAB_NAME}"',
    "account_id": "data.aws_caller_identity.current.account_id",
    "partition": "data.aws_partition.current.partition",
}


def _lab_ref(ref: str, managed: set[str]) -> bool:
    """ref is a value of this configuration's own lab resources or approved
    inputs, not a variable or data source that could name anything."""
    if ref in LAB_VALUE_REFS:  # each.* and count.* are not resolved here: they fail
        return True
    if ref.startswith(("data.aws_caller_identity.current", "data.aws_partition.current")):
        return True
    return any(_is_ref(ref, a) for a in managed)


def _config_scope_problems(doc: dict[str, Any], ctx: dict[str, Any]) -> list[str]:
    """A policy document rendered only at apply time: resource ARNs and
    confused-deputy condition values that are not constants must be built
    only from lab resources and approved inputs; anything else fails closed.
    The rendered result is checked again after apply (review_state)."""
    where, bad, managed = doc["address"], [], ctx.get("managed", set())
    for st in (doc.get("expressions") or {}).get("statement") or []:
        if str((st.get("effect") or {}).get("constant_value", "Allow")).lower() == "deny":
            continue
        res = st.get("resources") or {}
        if res and "constant_value" not in res:
            bad += [f"{where}: resource built from {r}" for r in _refs(res) if not _lab_ref(r, managed)]
        for c in st.get("condition") or []:
            var = (c.get("variable") or {}).get("constant_value")
            if var is None:
                bad.append(f"{where}: condition key not known at plan time")
                continue
            if str(var).lower() not in SOURCE_KEYS:
                continue
            test = (c.get("test") or {}).get("constant_value")
            if str(test).lower() not in SOURCE_OPS:
                bad.append(f"{where}: {test} on {var} does not limit the grant to this account")
            vals = c.get("values") or {}
            if "constant_value" in vals:
                bad += _source_problems(where, {"StringEquals": {var: vals["constant_value"]}}, ctx)
            else:
                bad += [f"{where}: {var} built from {r}" for r in _refs(vals) if not _lab_ref(r, managed)]
    return bad


def _rendered_problems(where: str, doc: dict[str, Any], ctx: dict[str, Any], *, trust: bool = False) -> list[str]:
    bad = []
    for st in _json_statements(doc):
        if st["principal"] is None and not trust:
            bad += _statement_problems(where, [st], ctx)
        elif str(st["effect"]).lower() != "deny":
            if st["not_keys"]:
                bad.append(f"{where}: {', '.join(st['not_keys'])} in an Allow statement")
            bad += _principal_problems(where, st, ctx, trust=trust)
    return bad


def _config_problems(plan: dict[str, Any], ctx: dict[str, Any]) -> dict[str, list[str]]:
    account_id, region = ctx["account_id"], ctx["region"]
    cfg = plan.get("configuration") or {}
    root = cfg.get("root_module") or {}
    resources = root.get("resources") or []
    provider_cfg = cfg.get("provider_config") or {}
    found: dict[str, list[str]] = {"provider": [], "data": [], "iam": [], "attach": [], "rules": []}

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
    trust_docs = {
        ".".join(x.split(".")[:3])
        for r in resources
        if r.get("type") == "aws_iam_role"
        for x in _refs((r.get("expressions") or {}).get("assume_role_policy"))
        if x.startswith("data.aws_iam_policy_document.")
    }
    ctx["trust_docs"] = trust_docs
    ctx["managed"] = {r["address"] for r in resources if r.get("mode") == "managed" and r.get("address")}

    for r in resources:
        if r.get("type") in ("aws_security_group", "aws_default_security_group"):
            ex = r.get("expressions") or {}
            found["rules"] += [f"{r['address']}: inline {k} rules configured" for k in ("ingress", "egress") if k in ex]
        if r.get("mode") == "data" and r.get("type") not in DATA_TYPES:
            found["data"].append(f"{r['address']} ({r.get('type')})")
        if r.get("mode") == "data" and r.get("type") == "aws_ssm_parameter":
            name = ((r.get("expressions") or {}).get("name") or {}).get("constant_value")
            if not (isinstance(name, str) and name.startswith("/aws/service/")):
                found["data"].append(f"{r['address']}: only constant public /aws/service/ parameters")
        if r.get("mode") == "managed" and r.get("type") in POLICY_ARGUMENTS:
            expr = (r.get("expressions") or {}).get(POLICY_ARGUMENTS[r["type"]])
            optional = r["type"] in ("aws_kms_key", "aws_sns_topic", "aws_sqs_queue", "aws_s3_bucket")
            if expr is not None or not optional:
                refs = _refs(expr)
                if not refs or not all(x.startswith("data.aws_iam_policy_document.") for x in refs):
                    found["iam"].append(f"{r['address']}: policy not built from a reviewed policy document")
        if r.get("mode") == "data" and r.get("type") == "aws_iam_policy_document":
            ex = r.get("expressions") or {}
            for key in ("source_policy_documents", "override_policy_documents", "source_json", "override_json"):
                if key in ex:
                    found["iam"].append(f"{r['address']}: {key} (write the statements in the document)")
            rendered = ctx["rendered"].get(r["address"])
            if rendered is not None:
                found["iam"] += _rendered_problems(r["address"], rendered, ctx, trust=r["address"] in trust_docs)
                continue
            found["iam"] += _config_principal_problems(r)
            found["iam"] += _config_scope_problems(r, ctx)
            plain = [
                st
                for st, raw in zip(_config_statements(r), ex.get("statement") or [], strict=True)
                if not raw.get("principals")
            ]
            found["iam"] += _statement_problems(r["address"], plain, ctx)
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
        if r.get("mode") == "managed" and r.get("type") == "aws_iam_role_policy_attachment":
            refs = _refs((r.get("expressions") or {}).get("role"))
            if not refs or not all(_is_ref(x, "aws_iam_role.runtime") for x in refs):
                found["iam"].append(
                    f"{r['address']}: managed policy attached to {refs or 'a role not from configuration'}"
                )
        if r.get("mode") == "managed" and r.get("type") == "aws_iam_instance_profile":
            refs = _refs((r.get("expressions") or {}).get("role"))
            if not refs or not all(_is_ref(x, "aws_iam_role.runtime") for x in refs):
                found["iam"].append(f"{r['address']}: instance profile role {refs or 'not from configuration'}")
        if r.get("mode") == "managed" and r.get("type") in (
            "aws_vpc_security_group_ingress_rule",
            "aws_vpc_security_group_egress_rule",
        ):
            refs = _refs((r.get("expressions") or {}).get("security_group_id"))
            if not refs or not all(_is_ref(x, "aws_security_group.edge") for x in refs):
                found["rules"].append(f"{r['address']}: rule on {refs or 'a group not from configuration'}")
        if r.get("type") == "aws_instance":
            ex = r.get("expressions") or {}
            prof = _refs(ex.get("iam_instance_profile"))
            if not prof or not all(_is_ref(x, "aws_iam_instance_profile.runtime") for x in prof):
                found["attach"].append(f"{r['address']}: instance profile {prof or 'not from configuration'}")
            for key in ("security_groups", "network_interface"):
                if key in ex:
                    found["attach"].append(f"{r['address']}: {key} configured")
            sg_refs = {x for x in _refs((r.get("expressions") or {}).get("vpc_security_group_ids")) if "." in x}
            other = {x for x in sg_refs if not _is_ref(x, "aws_security_group.edge")}
            if other or not sg_refs:
                found["attach"].append(f"{r['address']}: groups {sorted(sg_refs) or 'not from configuration'}")
    return found


def _prior(plan: dict[str, Any]) -> list[dict[str, Any]]:
    root = ((plan.get("prior_state") or {}).get("values") or {}).get("root_module") or {}
    return root.get("resources") or []


def review(
    plan: dict[str, Any],
    *,
    account_id: str,
    region: str,
    cidrs: list[str],
    allow_update: bool = False,
    github: dict[str, str] | None = None,
):
    """Return (results, counts); each result is (rule, ok, detail). `github`
    is infra/terraform/github-oidc.json, the only identity the OIDC trust may
    name."""
    prior = _prior(plan)
    # A data source Terraform re-reads at apply time ("read" in
    # resource_changes) may still have the previous apply's rendering in
    # prior_state; that rendering is stale and must not be trusted.
    deferred = {
        c["address"]
        for c in plan.get("resource_changes", [])
        if c.get("mode") == "data" and "read" in (c.get("change") or {}).get("actions", [])
    }
    rendered: dict[str, Any] = {}
    for r in prior:
        if r.get("address") in deferred:
            continue
        if r.get("type") == "aws_iam_policy_document" and isinstance((r.get("values") or {}).get("json"), str):
            try:
                rendered[r["address"]] = json.loads(r["values"]["json"])
            except ValueError:
                pass  # not rendered; the configuration check applies
    partition = next(
        (str((r.get("values") or {}).get("partition")) for r in prior if r.get("type") == "aws_partition"), "aws"
    )
    ctx = {"account_id": account_id, "region": region, "partition": partition, "github": github, "rendered": rendered}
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
        # Inline ingress/egress are optional and computed: unknown on create
        # even when not configured. Configured inline rules fail in the
        # configuration check; known ones are checked here.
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
    found = _config_problems(plan, ctx)
    rule("ingress only TCP 443 from approved CIDRs, rules only on the edge group", world + bad + found["rules"])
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
    caller = [r for r in prior if r.get("type") == "aws_caller_identity"]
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
        if c["type"] == "aws_cloudtrail" and after.get("is_multi_region_trail") is not False:
            effective.append(f"{c['address']}: trail is not single-region")
    rule("every resource in the approved region, credentials for the approved account", effective)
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
        arg = POLICY_ARGUMENTS.get(c["type"])
        if arg and isinstance(after.get(arg), str) and after[arg]:
            try:
                doc = json.loads(after[arg])
            except ValueError:
                iam.append(f"{c['address']}: policy is not JSON")
                continue
            iam += _rendered_problems(c["address"], doc, ctx)
        if c["type"] == "aws_iam_role" and isinstance(after.get("assume_role_policy"), str):
            try:
                iam += _rendered_problems(c["address"], json.loads(after["assume_role_policy"]), ctx, trust=True)
            except ValueError:
                iam.append(f"{c['address']}: trust policy is not JSON")
        if c["type"] == "aws_iam_role":
            for key in ("inline_policy", "managed_policy_arns"):
                val = after.get(key)
                if val and not all(isinstance(v, dict) and not v.get("policy") for v in val if v):
                    iam.append(f"{c['address']}: {key} in the plan")
    rule(
        "policies: no wildcard, IAM-write, PassRole, STS or execution actions; only approved principals",
        iam,
    )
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
    rule("the instance uses only the edge security group and the runtime instance profile", attach)
    return results, counts


# A policy argument anywhere on a line (also after "{" in a one-line block).
POLICY_ARG = re.compile(r"(?<![\w.\"-])(policy|assume_role_policy|policy_document)\s*=(?!=)\s*([^\n]*)")
DOC_REF = re.compile(r"^data\.aws_iam_policy_document\.[A-Za-z0-9_-]+\.json$")
BLOCK = re.compile(r'^\s*(resource|data)\s+"([\w-]+)"\s+"([\w-]+)"', re.M)


def _strip_comments(text: str) -> str:
    """Drop /* */ comments (keeping line numbers) and line comments (# and //)
    that are not inside a string on that line."""
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    out = []
    for line in text.split("\n"):
        quoted, cut = False, len(line)
        for i, ch in enumerate(line):
            if ch == '"' and (i == 0 or line[i - 1] != "\\"):
                quoted = not quoted
            elif not quoted and (ch == "#" or line.startswith("//", i)):
                cut = i
                break
        out.append(line[:cut])
    return "\n".join(out)


def source_addresses(tf_dir: Path) -> set[str]:
    """resource and data block addresses declared in the Terraform source."""
    out = set()
    for f in sorted(tf_dir.glob("*.tf")):
        for kind, typ, name in BLOCK.findall(_strip_comments(f.read_text())):
            out.add(f"{typ}.{name}" if kind == "resource" else f"data.{typ}.{name}")
    return out


def _locals(text: str) -> dict[str, list[str]]:
    """Top-level assignments inside locals blocks: name -> [expression]."""
    out: dict[str, list[str]] = {}
    depth, inside = 0, False
    for line in text.split("\n"):
        if depth == 0 and re.match(r"\s*locals\s*\{", line):
            inside = True
        elif inside and depth == 1:
            m = re.match(r"\s*(\w+)\s*=\s*(.*?)\s*$", line)
            if m:
                out.setdefault(m.group(1), []).append(m.group(2))
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            depth, inside = 0, False
    return out


def source_problems(tf_dir: Path, plan: dict[str, Any] | None = None) -> list[str]:
    """What the plan JSON cannot show: Terraform omits dynamic blocks from the
    configuration representation, and a function wrapped around a document
    reference (replace(), jsonencode()) looks like the bare reference. In the
    reviewed source every policy argument is exactly
    data.aws_iam_policy_document.<name>.json and no block is dynamic. JSON
    configuration (*.tf.json) is refused. With the plan, the plan's resource
    addresses must be exactly those declared here, so the verdict belongs to
    the source the plan was made from (docs/OWNER_ACTIONS.md step 6). Text in
    a heredoc that looks like a policy argument fails: that fails closed."""
    bad = [f"{f.name}: JSON configuration is not reviewed" for f in sorted(tf_dir.glob("*.tf.json"))]
    files = sorted(tf_dir.glob("*.tf"))
    if not files:
        return bad + [f"no Terraform files in {tf_dir}"]
    for f in files:
        for n, code in enumerate(_strip_comments(f.read_text()).split("\n"), 1):
            if re.search(r"\bdynamic\s+\"", code):
                bad.append(f"{f.name}:{n}: dynamic block")
            for m in POLICY_ARG.finditer(code):
                value = m.group(2).strip().rstrip("}").strip()
                if not DOC_REF.match(value):
                    bad.append(f"{f.name}:{n}: {m.group(1)} is not a plain policy document reference")
    defined: dict[str, list[str]] = {}
    for f in files:
        for k, v in _locals(_strip_comments(f.read_text())).items():
            defined.setdefault(k, []).extend(v)
    for k, want in LAB_LOCALS.items():
        if defined.get(k) != [want]:
            bad.append(f"local.{k} must be defined once as {want} (found {defined.get(k)})")
    if plan is not None:
        root = (plan.get("configuration") or {}).get("root_module") or {}
        planned = {r["address"] for r in root.get("resources") or [] if r.get("address")}
        src = source_addresses(tf_dir)
        if planned != src:
            diff = sorted(planned ^ src)
            bad.append(f"plan configuration differs from this source: {', '.join(diff[:5])}")
    return bad


def _state_exposure(resources: list[dict[str, Any]], cidrs: list[str]) -> list[str]:
    """Network and instance settings as applied: the same limits review()
    checks in the plan, so a rule or setting that was unknown before apply
    cannot slip through."""
    bad = []
    for cidr in cidrs:
        try:
            if ipaddress.ip_network(cidr, strict=False).prefixlen == 0:
                bad.append(f"approved CIDR list contains {cidr}")
        except ValueError:
            bad.append(f"invalid CIDR {cidr!r}")
    edge = [r for r in resources if r.get("address") == "aws_security_group.edge"]
    edge_id = ((edge[0].get("values") or {}).get("id")) if edge else None

    def ingress_ok(proto: Any, lo: Any, hi: Any, v4: list[Any], others: list[Any]) -> bool:
        return (str(proto), lo, hi) == ("tcp", 443, 443) and bool(v4) and set(v4) <= set(cidrs) and not any(others)

    def egress_ok(proto: Any, lo: Any, hi: Any) -> bool:
        return str(proto) == "tcp" and lo in EGRESS_TCP_PORTS and hi == lo

    for r in resources:
        if r.get("mode") != "managed":
            continue
        a, t, v = r["address"], r.get("type"), r.get("values") or {}
        if t == "aws_vpc_security_group_ingress_rule":
            if not ingress_ok(
                v.get("ip_protocol"),
                v.get("from_port"),
                v.get("to_port"),
                [v.get("cidr_ipv4")],
                [v.get("cidr_ipv6"), v.get("prefix_list_id"), v.get("referenced_security_group_id")],
            ):
                bad.append(f"{a}: ingress {v.get('ip_protocol')} {v.get('from_port')}-{v.get('to_port')}"
                           f" from {v.get('cidr_ipv4') or v.get('cidr_ipv6') or 'a group or prefix list'}")  # fmt: skip
        if t in ("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"):
            if v.get("security_group_id") != edge_id or edge_id is None:
                bad.append(f"{a}: rule on {v.get('security_group_id')}, not the edge group")
        if t == "aws_vpc_security_group_egress_rule" and not egress_ok(
            v.get("ip_protocol"), v.get("from_port"), v.get("to_port")
        ):
            bad.append(f"{a}: egress {v.get('ip_protocol')} {v.get('from_port')}-{v.get('to_port')}")
        if t == "aws_default_security_group" and (v.get("ingress") or v.get("egress")):
            bad.append(f"{a}: default group keeps rules")
        if t == "aws_security_group":
            # Inline rules are read back from AWS; on the edge group they may
            # mirror the separate rule resources, and must meet the same limits.
            for x in v.get("ingress") or []:
                if a != "aws_security_group.edge" or not ingress_ok(
                    x.get("protocol"), x.get("from_port"), x.get("to_port"), x.get("cidr_blocks") or [],
                    [x.get("ipv6_cidr_blocks"), x.get("prefix_list_ids"), x.get("security_groups"), x.get("self")],
                ):  # fmt: skip
                    bad.append(f"{a}: ingress {x.get('protocol')} {x.get('from_port')}-{x.get('to_port')}")
            for x in v.get("egress") or []:
                if a != "aws_security_group.edge" or not egress_ok(
                    x.get("protocol"), x.get("from_port"), x.get("to_port")
                ):
                    bad.append(f"{a}: egress {x.get('protocol')} {x.get('from_port')}-{x.get('to_port')}")
        if t == "aws_instance":
            if v.get("instance_type") not in INSTANCE_TYPES or v.get("key_name"):
                bad.append(f"{a}: {v.get('instance_type')}, key pair {v.get('key_name') or 'none'}")
            if ((v.get("metadata_options") or [{}])[0] or {}).get("http_tokens") != "required":
                bad.append(f"{a}: IMDSv2 not required")
            if v.get("vpc_security_group_ids") != [edge_id] or edge_id is None:
                bad.append(f"{a}: groups {v.get('vpc_security_group_ids')}")
            if v.get("iam_instance_profile") != f"{LAB_NAME}-runtime":
                bad.append(f"{a}: instance profile {v.get('iam_instance_profile')}")
        if t == "aws_iam_role":
            for arn in v.get("managed_policy_arns") or []:
                if str(arn).rsplit("/", 1)[-1] not in MANAGED_POLICIES or ":iam::aws:policy/" not in str(arn):
                    bad.append(f"{a}: managed policy {arn}")
    return bad


def review_state(
    state: dict[str, Any],
    *,
    account_id: str,
    region: str,
    github: dict[str, str] | None,
    cidrs: list[str] | None = None,
    expected: set[str] | None = None,
) -> list[tuple[str, bool, str]]:
    """After apply (terraform show -json of the state): every policy as AWS
    received it, rendered, including those that were only known at apply
    time, plus network exposure, the instance settings and, with `expected`
    (the source's addresses), the resource set. A failure here means the lab
    is destroyed, not repaired in place."""
    root = (state.get("values") or {}).get("root_module") or {}
    resources = root.get("resources") or []
    partition = next(
        (str((r.get("values") or {}).get("partition")) for r in resources if r.get("type") == "aws_partition"), "aws"
    )
    ctx = {"account_id": account_id, "region": region, "partition": partition, "github": github}
    bad, checked = [], 0
    if root.get("child_modules"):
        bad.append("state has child modules")
    if expected is not None:
        got = {re.sub(r"\[.*\]$", "", str(r.get("address"))) for r in resources}
        # create_github_oidc_provider = false: the account's existing provider
        # is used (count 0), so the lab's own provider is absent by design.
        optional_addresses = {"aws_iam_openid_connect_provider.github"}
        bad += [f"{a}: in the source, missing from the state" for a in sorted(expected - got - optional_addresses)]
        bad += [f"{a}: in the state, not in the source" for a in sorted(got - expected)]
    bad += _state_exposure(resources, list(cidrs or []))
    # A topic, queue or bucket with its own policy resource: that resource is
    # the policy AWS holds. The parent's attribute can still carry the default
    # read at creation (an SNS topic's default policy names every principal).
    links = {"aws_sns_topic_policy": "arn", "aws_sqs_queue_policy": "queue_url", "aws_s3_bucket_policy": "bucket"}
    governed = {
        (r.get("values") or {}).get(links[r["type"]])
        for r in resources
        if r.get("type") in links and r.get("mode") == "managed"
    } - {None, ""}
    own_key = {"aws_sns_topic": "arn", "aws_sqs_queue": "url", "aws_s3_bucket": "bucket"}
    role_policies = {
        ((r.get("values") or {}).get("role"), (r.get("values") or {}).get("name"))
        for r in resources
        if r.get("type") == "aws_iam_role_policy" and r.get("mode") == "managed"
    }
    optional = {"aws_kms_key", "aws_sns_topic", "aws_sqs_queue", "aws_s3_bucket"}
    for r in resources:
        if r.get("mode") != "managed":
            continue
        values = r.get("values") or {}
        if r.get("type") not in APPROVED_TYPES:
            bad.append(f"{r['address']}: type {r.get('type')} not approved")
        if r.get("type") == "aws_iam_role_policy_attachment":
            arn = str(values.get("policy_arn") or "")
            if arn.rsplit("/", 1)[-1] not in MANAGED_POLICIES or ":iam::aws:policy/" not in arn:
                bad.append(f"{r['address']}: managed policy {arn or 'missing'}")
            if values.get("role") != f"{LAB_NAME}-runtime":
                bad.append(f"{r['address']}: managed policy attached to {values.get('role')}")
        docs = []
        arg = POLICY_ARGUMENTS.get(r.get("type", ""))
        key = own_key.get(r.get("type", ""))
        if key and values.get(key) in governed:
            arg = None  # checked through its policy resource
        if arg and values.get(arg):
            docs.append((values[arg], False))
        elif arg and r.get("type") not in optional:
            bad.append(f"{r['address']}: no {arg} in the state")
        if r.get("type") == "aws_iam_role":
            docs.append((values.get("assume_role_policy"), True))
            # After a refresh the role lists the policies of its aws_iam_role_policy
            # resources here too; those are checked through the resources.
            for p in values.get("inline_policy") or []:
                if isinstance(p, dict) and p.get("policy") and (values.get("name"), p.get("name")) not in role_policies:
                    bad.append(f"{r['address']}: inline policy {p.get('name')} on the role")
        for text, trust in docs:
            try:
                doc = json.loads(text) if isinstance(text, str) else None
            except ValueError:
                doc = None
            if not isinstance(doc, dict):
                bad.append(f"{r['address']}: policy is not JSON")
                continue
            checked += 1
            bad += _rendered_problems(r["address"], doc, ctx, trust=trust)
    if not checked:
        bad.append("no policy found in the state")
    return [
        (
            f"applied state ({checked} policies): no wildcard, IAM-write, PassRole, STS or execution actions;"
            " only approved principals; ingress only TCP 443 from approved CIDRs; instance settings;"
            " resource set equals the source",
            not bad,
            "; ".join(bad[:10]) if bad else "ok",
        )
    ]
