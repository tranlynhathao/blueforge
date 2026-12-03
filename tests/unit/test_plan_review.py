"""Plan review rules, on synthetic plan JSON shaped like `terraform show -json`."""

import copy

import pytest

from blueforge.plan_review import review

ACCOUNT, REGION, CIDR = "111122223333", "ap-southeast-1", "203.0.113.10/32"
TAGS = {"Project": "blueforge"}


def rc(address, typ, after, actions=("create",)):
    return {"address": address, "mode": "managed", "type": typ, "change": {"actions": list(actions), "after": after}}


def doc(address, actions, principals=False):
    st = {"actions": {"constant_value": actions}}
    if principals:
        st["principals"] = [{"type": {"constant_value": "Service"}}]
    return {"address": address, "mode": "data", "type": "aws_iam_policy_document", "expressions": {"statement": [st]}}


OIDC_SUB = "repo:o@1/r@2:ref:refs/heads/main"
WORKFLOW_REF = "o/r/.github/workflows/cloud-verify.yml@refs/heads/main"
GH = "token.actions.githubusercontent.com"


def trust(address, kind, ids, action, conditions=()):
    st = {
        "actions": {"constant_value": [action]},
        "principals": [{"type": {"constant_value": kind}, "identifiers": ids}],
        "condition": [
            {"test": {"constant_value": t}, "variable": {"constant_value": v}, "values": {"constant_value": vals}}
            for t, v, vals in conditions
        ],
    }
    return {"address": address, "mode": "data", "type": "aws_iam_policy_document", "expressions": {"statement": [st]}}


def role(name, doc_name):
    ref = f"data.aws_iam_policy_document.{doc_name}"
    return {"address": f"aws_iam_role.{name}", "mode": "managed", "type": "aws_iam_role",
            "expressions": {"assume_role_policy": {"references": [f"{ref}.json", ref]}}}  # fmt: skip


GOOD = {
    "variables": {"account_id": {"value": ACCOUNT}, "region": {"value": REGION}},
    "prior_state": {"values": {"root_module": {"resources": [
        {"address": "data.aws_caller_identity.current", "mode": "data", "type": "aws_caller_identity",
         "values": {"account_id": ACCOUNT}},
    ]}}},
    "configuration": {
        "provider_config": {"aws": {
            "name": "aws", "full_name": "registry.terraform.io/hashicorp/aws",
            "expressions": {"allowed_account_ids": {"references": ["var.account_id"]},
                            "region": {"references": ["var.region"]}},
        }},
        "root_module": {"resources": [
            {"address": "data.aws_caller_identity.current", "mode": "data", "type": "aws_caller_identity"},
            doc("data.aws_iam_policy_document.runtime", ["logs:PutLogEvents", "s3:GetObject", "kms:Decrypt"]),
            doc("data.aws_iam_policy_document.verifier", ["ec2:DescribeInstances", "iam:SimulatePrincipalPolicy"]),
            doc("data.aws_iam_policy_document.kms", ["kms:*"], principals=True),
            {"address": "aws_iam_role_policy.runtime", "mode": "managed", "type": "aws_iam_role_policy",
             "expressions": {"policy": {"references": ["data.aws_iam_policy_document.runtime.json",
                                                       "data.aws_iam_policy_document.runtime"]}}},
            {"address": "data.aws_ssm_parameter.al2023", "mode": "data", "type": "aws_ssm_parameter",
             "expressions": {"name": {"constant_value": "/aws/service/ami-amazon-linux-latest/x"}}},
            {"address": "aws_instance.workload", "mode": "managed", "type": "aws_instance",
             "expressions": {"vpc_security_group_ids": {"references": ["aws_security_group.edge.id",
                                                                       "aws_security_group.edge"]}}},
            trust("data.aws_iam_policy_document.ec2_assume", "Service",
                  {"constant_value": ["ec2.amazonaws.com"]}, "sts:AssumeRole"),
            role("runtime", "ec2_assume"),
            trust("data.aws_iam_policy_document.verifier_assume", "Federated",
                  {"references": ["local.github_oidc_arn"]}, "sts:AssumeRoleWithWebIdentity",
                  [("StringEquals", "token.actions.githubusercontent.com:aud", ["sts.amazonaws.com"]),
                   ("StringEquals", "token.actions.githubusercontent.com:sub", [OIDC_SUB]),
                   ("StringEquals", f"{GH}:repository_id", ["2"]),
                   ("StringEquals", f"{GH}:repository_owner_id", ["1"]),
                   ("StringEquals", f"{GH}:ref", ["refs/heads/main"]),
                   ("StringEquals", f"{GH}:job_workflow_ref", [WORKFLOW_REF]),
                   ("StringEquals", f"{GH}:actor_id", ["1"])]),
            role("verifier", "verifier_assume"),
        ]},
    },
    "resource_changes": [
        rc('aws_vpc_security_group_ingress_rule.https["x"]', "aws_vpc_security_group_ingress_rule",
           {"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": CIDR, "tags_all": TAGS}),
        rc("aws_instance.workload", "aws_instance",
           {"instance_type": "t3a.small", "metadata_options": [{"http_tokens": "required"}],
            "key_name": None, "tags_all": TAGS, "region": REGION}),
        rc("aws_kms_alias.lab", "aws_kms_alias", {"name": "alias/blueforge"}),
        rc('aws_vpc_security_group_egress_rule.edge["https"]', "aws_vpc_security_group_egress_rule",
           {"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "0.0.0.0/0", "tags_all": TAGS}),
        rc("aws_iam_role_policy_attachment.runtime_ssm", "aws_iam_role_policy_attachment",
           {"policy_arn": "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"}),
    ],
}  # fmt: skip


def failed(plan, **kw):
    results, _ = review(plan, account_id=ACCOUNT, region=REGION, cidrs=[CIDR], **kw)
    return [name for name, ok, _ in results if not ok]


def test_approved_plan_passes():
    assert failed(GOOD) == []


def mutate(fn):
    p = copy.deepcopy(GOOD)
    fn(p)
    return p


def test_ssh_rule_fails():
    p = mutate(lambda p: p["resource_changes"][0]["change"]["after"].update(from_port=22, to_port=22))
    assert failed(p) == ["ingress only TCP 443 from approved CIDRs"]


def test_internet_wide_https_fails():
    p = mutate(lambda p: p["resource_changes"][0]["change"]["after"].update(cidr_ipv4="0.0.0.0/0"))
    assert failed(p) == ["ingress only TCP 443 from approved CIDRs"]


def test_unapproved_resource_type_fails():
    p = mutate(lambda p: p["resource_changes"].append(rc("aws_nat_gateway.n", "aws_nat_gateway", {"tags_all": TAGS})))
    assert failed(p) == ["only approved resource types"]


def test_replace_fails_and_update_needs_flag():
    p = mutate(lambda p: p["resource_changes"][1]["change"].update(actions=["delete", "create"]))
    assert "no delete or replace, no update" in failed(p)
    p = mutate(lambda p: p["resource_changes"][1]["change"].update(actions=["update"]))
    assert failed(p) != [] and failed(p, allow_update=True) == []


def test_larger_instance_or_imdsv1_fails():
    p = mutate(lambda p: p["resource_changes"][1]["change"]["after"].update(instance_type="m5.large"))
    assert len(failed(p)) == 1
    p = mutate(
        lambda p: p["resource_changes"][1]["change"]["after"].update(metadata_options=[{"http_tokens": "optional"}])
    )
    assert len(failed(p)) == 1


def test_wrong_region_and_missing_tags_fail():
    p = mutate(lambda p: p["variables"]["region"].update(value="us-east-1"))
    assert failed(p) == ["account and region match the environment"]
    p = mutate(lambda p: p["resource_changes"][1]["change"]["after"].update(tags_all={}))
    assert failed(p) == ["taggable resources carry Project=blueforge"]


def test_world_open_cidr_in_the_approved_list_fails():
    results, _ = review(GOOD, account_id=ACCOUNT, region=REGION, cidrs=[CIDR, "0.0.0.0/0"])
    assert [n for n, ok, _ in results if not ok] == ["ingress only TCP 443 from approved CIDRs"]


def test_rule_values_unknown_until_apply_fail():
    p = mutate(lambda p: p["resource_changes"][0]["change"].update(after_unknown={"cidr_ipv4": True}))
    assert failed(p) == ["ingress only TCP 443 from approved CIDRs"]


def test_egress_beyond_the_exception_fails():
    p = mutate(lambda p: p["resource_changes"][3]["change"]["after"].update(ip_protocol="-1", from_port=-1, to_port=-1))
    assert failed(p) == ["egress only TCP 443/80 (EXC-002)"]


def test_tag_removal_on_update_fails():
    p = mutate(lambda p: p["resource_changes"][1]["change"].update(actions=["update"]))
    p["resource_changes"][1]["change"]["after"]["tags_all"] = {}
    assert failed(p, allow_update=True) == ["taggable resources carry Project=blueforge"]


def test_other_providers_modules_and_accounts_fail():
    rule = "only the hashicorp/aws provider, pinned to the approved account and region"
    p = mutate(lambda p: p["configuration"]["provider_config"].update({"aws.other": {"alias": "other"}}))
    assert failed(p) == [rule]
    p = mutate(lambda p: p["configuration"]["root_module"].update(module_calls={"m": {}}))
    assert failed(p) == [rule]
    p = mutate(
        lambda p: p["configuration"]["provider_config"]["aws"]["expressions"].update(
            allowed_account_ids={"constant_value": ["999999999999"]}
        )
    )
    assert failed(p) == [rule]


def test_unlisted_data_source_fails():
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"].append(
            {"address": "data.external.x", "mode": "data", "type": "external"}
        )
    )
    assert failed(p) == ["data sources only from the read-only allowlist"]


@pytest.mark.parametrize(
    "action",
    [
        "iam:PassRole",
        "iam:AttachRolePolicy",
        "*",
        "s3:*",
        "sts:AssumeRole",
        "ssm:SendCommand",
        "ec2:AuthorizeSecurityGroupIngress",
    ],
)
def test_privileged_identity_grants_fail(action):
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"][1]["expressions"]["statement"][0]["actions"][
            "constant_value"
        ].append(action)
    )
    assert failed(p) == ["identity policies grant no wildcard, IAM-write, PassRole, STS or execution actions"]


def test_unlisted_managed_policy_and_inline_admin_fail():
    rule = "identity policies grant no wildcard, IAM-write, PassRole, STS or execution actions"
    p = mutate(
        lambda p: p["resource_changes"][4]["change"]["after"].update(
            policy_arn="arn:aws:iam::aws:policy/AdministratorAccess"
        )
    )
    assert failed(p) == [rule]
    p = mutate(
        lambda p: p["resource_changes"].append(
            rc(
                "aws_iam_role_policy.x",
                "aws_iam_role_policy",
                {"policy": '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}'},
            )
        )
    )
    assert failed(p) == [rule]


def test_instance_with_another_group_fails():
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"][6]["expressions"]["vpc_security_group_ids"][
            "references"
        ].append("aws_security_group.canary.id")
    )
    assert failed(p) == ["the instance uses only the edge security group"]


def test_the_real_runtime_and_verifier_grants_pass_the_gate():
    """Every action the lab's identity policies grant (infra/terraform/iam.tf)."""
    import re
    from pathlib import Path

    from blueforge.plan_review import DANGEROUS_ACTION

    tf = (Path(__file__).parents[2] / "infra/terraform/iam.tf").read_text()
    actions = []
    for name in ("runtime", "verifier"):
        block = re.search(rf'data "aws_iam_policy_document" "{name}" \{{(.*?)\n\}}', tf, re.S).group(1)
        for statement in block.split("statement {")[1:]:
            if 'effect    = "Deny"' not in statement:  # the gate also skips Deny statements
                actions += re.findall(r'"([a-z0-9-]+:[A-Za-z*]+)"', statement)
    assert len(actions) > 20
    assert [a for a in actions if DANGEROUS_ACTION.search(a)] == []


def test_role_policy_not_from_a_reviewed_document_fails():
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"][4]["expressions"].update(
            policy={"references": ["local.handwritten_policy"]}
        )
    )
    assert failed(p) == ["identity policies grant no wildcard, IAM-write, PassRole, STS or execution actions"]


def test_private_ssm_parameter_lookup_fails():
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"][5]["expressions"].update(
            name={"constant_value": "/prod/db/password"}
        )
    )
    assert failed(p) == ["data sources only from the read-only allowlist"]


REGION_RULE = "every resource in the approved region, credentials for the approved account"
IAM_RULE = "identity policies grant no wildcard, IAM-write, PassRole, STS or execution actions"


def test_resource_planned_in_another_region_fails():
    p = mutate(lambda p: p["resource_changes"][1]["change"]["after"].update(region="us-east-1"))
    assert failed(p) == [REGION_RULE]
    p = mutate(lambda p: p["resource_changes"][1]["change"].update(after_unknown={"region": True}))
    assert failed(p) == [REGION_RULE]


def test_plan_made_with_another_accounts_credentials_fails():
    p = mutate(lambda p: p["prior_state"]["values"]["root_module"]["resources"][0]["values"].update(account_id="9"))
    assert failed(p) == [REGION_RULE]
    p = mutate(lambda p: p.pop("prior_state"))
    assert failed(p) == [REGION_RULE]


@pytest.mark.parametrize("key", ["inline_policy", "managed_policy_arns"])
def test_policies_carried_on_the_role_fail(key):
    p = mutate(lambda p: p["configuration"]["root_module"]["resources"][8]["expressions"].update({key: {}}))
    assert failed(p) == [IAM_RULE]


def test_role_with_wider_trust_fails():
    resources = GOOD["configuration"]["root_module"]["resources"]
    # any AWS principal
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"][7]["expressions"]["statement"][0]["principals"][
            0
        ].update(type={"constant_value": "AWS"}, identifiers={"constant_value": ["*"]})
    )
    assert failed(p) == [IAM_RULE]
    # OIDC trust without the subject condition, or with a wildcard subject
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"][9]["expressions"]["statement"][0]["condition"].pop(1)
    )
    assert failed(p) == [IAM_RULE]
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"][9]["expressions"]["statement"][0]["condition"][
            1
        ].update(test={"constant_value": "StringLike"}, values={"constant_value": ["repo:o/*"]})
    )
    assert failed(p) == [IAM_RULE]
    assert resources[8]["address"] == "aws_iam_role.runtime"


def _verifier_conditions(p):
    return p["configuration"]["root_module"]["resources"][9]["expressions"]["statement"][0]["condition"]


@pytest.mark.parametrize(
    "condition",
    [
        # a claim outside the reviewed list (names can be reused; IDs cannot)
        ("StringEquals", f"{GH}:actor", ["o"]),
        # a pattern or a second accepted value widens who can assume the role
        ("StringLike", f"{GH}:ref", ["refs/heads/*"]),
        ("StringEquals", f"{GH}:job_workflow_ref", ["o/r/.github/workflows/*@refs/heads/main"]),
        ("StringEquals", f"{GH}:actor_id", ["1", "3"]),
    ],
)
def test_oidc_trust_with_a_loose_extra_condition_fails(condition):
    t, v, vals = condition
    extra = {"test": {"constant_value": t}, "variable": {"constant_value": v}, "values": {"constant_value": vals}}
    p = mutate(lambda p: _verifier_conditions(p).append(extra))
    assert failed(p) == [IAM_RULE]


def test_oidc_trust_with_exact_claim_conditions_passes():
    assert len(_verifier_conditions(GOOD)) == 7
    assert failed(GOOD) == []


def test_instance_with_two_groups_in_the_plan_fails():
    p = mutate(
        lambda p: p["resource_changes"][1]["change"]["after"].update(
            vpc_security_group_ids=["sg-edge", "sg-0123456789abcdef0"]
        )
    )
    assert failed(p) == ["the instance uses only the edge security group"]
