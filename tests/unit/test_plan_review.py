"""Plan review rules, on synthetic plan JSON shaped like `terraform show -json`."""

import copy
import json

import pytest

from blueforge.plan_review import review, review_state, source_problems

ACCOUNT, REGION, CIDR = "111122223333", "ap-southeast-1", "203.0.113.10/32"
TAGS = {"Project": "blueforge"}


def rc(address, typ, after, actions=("create",), unknown=None):
    change = {"actions": list(actions), "after": after}
    if unknown:
        change["after_unknown"] = unknown
    return {"address": address, "mode": "managed", "type": typ, "change": change}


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


GITHUB = {"repository": "o/r", "owner_id": "1", "repository_id": "2", "actor_id": "1",
          "workflow_path": ".github/workflows/cloud-verify.yml", "ref": "refs/heads/main"}  # fmt: skip
ROOT = f"arn:aws:iam::{ACCOUNT}:root"
OIDC_ARN = f"arn:aws:iam::{ACCOUNT}:oidc-provider/{GH}"
KMS_RENDERED = {"Statement": [
    {"Sid": "AccountAdministration", "Effect": "Allow", "Action": "kms:*", "Resource": "*",
     "Principal": {"AWS": ROOT}},
    {"Sid": "CloudTrailDecryptTrail", "Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*",
     "Principal": {"Service": "cloudtrail.amazonaws.com"}},
    {"Sid": "CloudWatchLogsEncrypt", "Effect": "Allow", "Action": ["kms:Encrypt*", "kms:Decrypt*"], "Resource": "*",
     "Principal": {"Service": f"logs.{REGION}.amazonaws.com"}},
]}  # fmt: skip
TRUST_RENDERED = {"Statement": [
    {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity", "Principal": {"Federated": OIDC_ARN},
     "Condition": {"StringEquals": {f"{GH}:aud": "sts.amazonaws.com", f"{GH}:sub": OIDC_SUB,
                                    f"{GH}:repository_id": "2", f"{GH}:repository_owner_id": "1",
                                    f"{GH}:ref": "refs/heads/main", f"{GH}:job_workflow_ref": WORKFLOW_REF,
                                    f"{GH}:actor_id": "1"}}},
]}  # fmt: skip


def rendered(address, document):
    return {"address": address, "mode": "data", "type": "aws_iam_policy_document",
            "values": {"json": json.dumps(document)}}  # fmt: skip


GOOD = {
    "variables": {"account_id": {"value": ACCOUNT}, "region": {"value": REGION}},
    "prior_state": {"values": {"root_module": {"resources": [
        {"address": "data.aws_caller_identity.current", "mode": "data", "type": "aws_caller_identity",
         "values": {"account_id": ACCOUNT}},
        {"address": "data.aws_partition.current", "mode": "data", "type": "aws_partition",
         "values": {"partition": "aws"}},
        rendered("data.aws_iam_policy_document.kms", KMS_RENDERED),
        rendered("data.aws_iam_policy_document.verifier_assume", TRUST_RENDERED),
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
                                                                       "aws_security_group.edge"]},
                             "iam_instance_profile": {"references": ["aws_iam_instance_profile.runtime.name",
                                                                     "aws_iam_instance_profile.runtime"]}}},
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
            {"address": "aws_iam_instance_profile.runtime", "mode": "managed", "type": "aws_iam_instance_profile",
             "expressions": {"role": {"references": ["aws_iam_role.runtime.name", "aws_iam_role.runtime"]}}},
            {"address": "aws_vpc_security_group_ingress_rule.https", "mode": "managed",
             "type": "aws_vpc_security_group_ingress_rule",
             "expressions": {"security_group_id": {"references": ["aws_security_group.edge.id",
                                                                  "aws_security_group.edge"]}}},
            {"address": "aws_kms_key.lab", "mode": "managed", "type": "aws_kms_key",
             "expressions": {"policy": {"references": ["data.aws_iam_policy_document.kms.json",
                                                       "data.aws_iam_policy_document.kms"]}}},
            {"address": "aws_security_group.edge", "mode": "managed", "type": "aws_security_group",
             "expressions": {"name": {"constant_value": "blueforge-edge"}}},
            {"address": "aws_security_group.canary", "mode": "managed", "type": "aws_security_group",
             "expressions": {"name": {"constant_value": "blueforge-canary"}}},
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
        # ingress/egress are optional and computed in the provider schema:
        # unknown on create although no inline rule is configured
        rc("aws_security_group.edge", "aws_security_group", {"tags_all": TAGS, "region": REGION},
           unknown={"ingress": True, "egress": True}),
        rc("aws_security_group.canary", "aws_security_group", {"tags_all": TAGS, "region": REGION},
           unknown={"ingress": True, "egress": True}),
    ],
}  # fmt: skip


def failed(plan, **kw):
    kw.setdefault("github", GITHUB)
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
    assert failed(p) == [INGRESS_RULE]


def test_internet_wide_https_fails():
    p = mutate(lambda p: p["resource_changes"][0]["change"]["after"].update(cidr_ipv4="0.0.0.0/0"))
    assert failed(p) == [INGRESS_RULE]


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
    results, _ = review(GOOD, account_id=ACCOUNT, region=REGION, cidrs=[CIDR, "0.0.0.0/0"], github=GITHUB)
    assert [n for n, ok, _ in results if not ok] == [INGRESS_RULE]


def test_rule_values_unknown_until_apply_fail():
    p = mutate(lambda p: p["resource_changes"][0]["change"].update(after_unknown={"cidr_ipv4": True}))
    assert failed(p) == [INGRESS_RULE]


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
    assert failed(p) == [IAM_RULE]


def test_unlisted_managed_policy_and_inline_admin_fail():
    rule = IAM_RULE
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
    assert failed(p) == [ATTACH_RULE]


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
    assert failed(p) == [IAM_RULE]


def test_private_ssm_parameter_lookup_fails():
    p = mutate(
        lambda p: p["configuration"]["root_module"]["resources"][5]["expressions"].update(
            name={"constant_value": "/prod/db/password"}
        )
    )
    assert failed(p) == ["data sources only from the read-only allowlist"]


REGION_RULE = "every resource in the approved region, credentials for the approved account"
IAM_RULE = "policies: no wildcard, IAM-write, PassRole, STS or execution actions; only approved principals"
INGRESS_RULE = "ingress only TCP 443 from approved CIDRs, rules only on the edge group"
ATTACH_RULE = "the instance uses only the edge security group and the runtime instance profile"


def test_resource_planned_in_another_region_fails():
    p = mutate(lambda p: p["resource_changes"][1]["change"]["after"].update(region="us-east-1"))
    assert failed(p) == [REGION_RULE]
    p = mutate(lambda p: p["resource_changes"][1]["change"].update(after_unknown={"region": True}))
    assert failed(p) == [REGION_RULE]


def test_plan_made_with_another_accounts_credentials_fails():
    p = mutate(lambda p: p["prior_state"]["values"]["root_module"]["resources"][0]["values"].update(account_id="9"))
    assert failed(p) == [REGION_RULE]
    # without prior_state no policy document was rendered either, so the
    # account principal of the key policy cannot be proven (fails closed)
    p = mutate(lambda p: p.pop("prior_state"))
    assert failed(p) == [REGION_RULE, IAM_RULE]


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
    assert failed(p) == [ATTACH_RULE]


# --- review 3: rendered policies, principals, profile, rule targets ----------


def _prior_doc(p, address):
    res = p["prior_state"]["values"]["root_module"]["resources"]
    entry = next(r for r in res if r["address"] == address)
    return entry, json.loads(entry["values"]["json"])


def _set_prior_doc(p, address, document):
    entry, _ = _prior_doc(p, address)
    entry["values"]["json"] = json.dumps(document)


def _config(p, address):
    return next(r for r in p["configuration"]["root_module"]["resources"] if r["address"] == address)


@pytest.mark.parametrize(
    "key,value",
    [
        ("repository_id", "999"),  # another repository
        ("actor_id", "7"),  # another person can dispatch
        ("ref", "refs/heads/dev"),
        ("job_workflow_ref", "o/r/.github/workflows/ci.yml@refs/heads/main"),
    ],
)
def test_rendered_trust_that_differs_from_github_oidc_json_fails(key, value):
    def change(p):
        _, d = _prior_doc(p, "data.aws_iam_policy_document.verifier_assume")
        d["Statement"][0]["Condition"]["StringEquals"][f"{GH}:{key}"] = value
        _set_prior_doc(p, "data.aws_iam_policy_document.verifier_assume", d)

    assert failed(mutate(change)) == [IAM_RULE]


def test_rendered_trust_without_an_approved_identity_fails():
    assert failed(GOOD, github=None) == [IAM_RULE]


def test_config_trust_missing_a_claim_condition_fails():
    p = mutate(lambda p: _config(p, "data.aws_iam_policy_document.verifier_assume")["expressions"]["statement"][0][
        "condition"].pop())  # fmt: skip
    assert failed(p) == [IAM_RULE]


@pytest.mark.parametrize(
    "principal",
    [
        {"AWS": "arn:aws:iam::999999999999:root"},  # cross-account key access
        {"AWS": "*"},
        {"Service": "lambda.amazonaws.com"},
        "*",
    ],
)
def test_resource_policy_with_another_principal_fails(principal):
    def change(p):
        _, d = _prior_doc(p, "data.aws_iam_policy_document.kms")
        d["Statement"].append({"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*", "Principal": principal})
        _set_prior_doc(p, "data.aws_iam_policy_document.kms", d)

    assert failed(mutate(change)) == [IAM_RULE]


def test_unrendered_policy_with_an_account_principal_fails_closed():
    def change(p):
        res = p["prior_state"]["values"]["root_module"]["resources"]
        res[:] = [r for r in res if r["address"] != "data.aws_iam_policy_document.kms"]
        _config(p, "data.aws_iam_policy_document.kms")["expressions"]["statement"][0]["principals"] = [
            {"type": {"constant_value": "AWS"}, "identifiers": {"references": ["local.account_id"]}}
        ]

    assert failed(mutate(change)) == [IAM_RULE]


def test_key_policy_not_from_a_policy_document_fails():
    p = mutate(lambda p: _config(p, "aws_kms_key.lab")["expressions"].update(policy={"constant_value": "{}"}))
    assert failed(p) == [IAM_RULE]


@pytest.mark.parametrize("action", ["s3:GetObject", "kms:Decrypt", "logs:GetLogEvents"])
def test_data_read_on_every_resource_fails(action):
    def change(p):
        st = _config(p, "data.aws_iam_policy_document.verifier")["expressions"]["statement"][0]
        st["actions"]["constant_value"].append(action)
        st["resources"] = {"constant_value": ["*"]}

    assert failed(mutate(change)) == [IAM_RULE]


def test_metadata_reads_on_every_resource_pass():
    def change(p):
        st = _config(p, "data.aws_iam_policy_document.verifier")["expressions"]["statement"][0]
        st["actions"]["constant_value"] = [
            "ec2:DescribeInstances",
            "sns:GetTopicAttributes",
            "events:ListTargetsByRule",
        ]
        st["resources"] = {"constant_value": ["*"]}

    assert failed(mutate(change)) == []


@pytest.mark.parametrize("action", ["s3:Get*", "s3:*Object", "kms:Re?ncrypt"])
def test_partial_action_wildcards_fail(action):
    p = mutate(lambda p: _config(p, "data.aws_iam_policy_document.runtime")["expressions"]["statement"][0][
        "actions"]["constant_value"].append(action))  # fmt: skip
    assert failed(p) == [IAM_RULE]


def test_instance_with_another_instance_profile_fails():
    p = mutate(lambda p: _config(p, "aws_instance.workload")["expressions"].update(
        iam_instance_profile={"constant_value": "existing-admin-profile"}))  # fmt: skip
    assert failed(p) == [ATTACH_RULE]


def test_instance_profile_for_another_role_fails():
    p = mutate(lambda p: _config(p, "aws_iam_instance_profile.runtime")["expressions"].update(
        role={"constant_value": "existing-admin-role"}))  # fmt: skip
    assert failed(p) == [IAM_RULE]


def test_ingress_rule_on_another_group_fails():
    p = mutate(lambda p: _config(p, "aws_vpc_security_group_ingress_rule.https")["expressions"].update(
        security_group_id={"constant_value": "sg-0123456789abcdef0"}))  # fmt: skip
    assert failed(p) == [INGRESS_RULE]


def test_configured_inline_group_rules_fail():
    # unknown inline rules pass only while none are configured (GOOD); a
    # configured inline rule fails whether or not its value is known
    def change(p):
        _config(p, "aws_security_group.canary")["expressions"]["ingress"] = [{"from_port": {"references": ["var.x"]}}]

    assert failed(mutate(change)) == [INGRESS_RULE]


def test_multi_region_trail_fails():
    def change(p):
        p["resource_changes"].append(
            rc("aws_cloudtrail.lab", "aws_cloudtrail", {"is_multi_region_trail": True, "tags_all": TAGS})
        )

    assert failed(mutate(change)) == [REGION_RULE]
    single = mutate(
        lambda p: p["resource_changes"].append(
            rc("aws_cloudtrail.lab", "aws_cloudtrail", {"is_multi_region_trail": False, "tags_all": TAGS})
        )
    )
    assert failed(single) == []


def test_stale_rendering_of_a_document_read_at_apply_is_not_trusted():
    # update plan: prior_state still holds the last apply's key policy, but
    # Terraform re-reads the document at apply time; only the configuration
    # can be checked, and its account principal cannot be proven (fails closed)
    def change(p):
        p["resource_changes"].append(
            {"address": "data.aws_iam_policy_document.kms", "mode": "data", "type": "aws_iam_policy_document",
             "change": {"actions": ["read"], "after": None}}
        )  # fmt: skip
        _config(p, "data.aws_iam_policy_document.kms")["expressions"]["statement"][0]["principals"] = [
            {"type": {"constant_value": "AWS"}, "identifiers": {"references": ["local.account_id"]}}
        ]

    assert failed(mutate(change)) == [IAM_RULE]


# --- review 4: exact references, resource scope, trust, source conditions ----


@pytest.mark.parametrize(
    "address,key,ref,rule",
    [
        ("aws_instance.workload", "iam_instance_profile", "aws_iam_instance_profile.runtime_admin", ATTACH_RULE),
        ("aws_iam_instance_profile.runtime", "role", "aws_iam_role.runtime2", IAM_RULE),
        ("aws_vpc_security_group_ingress_rule.https", "security_group_id", "aws_security_group.edge_open",
         INGRESS_RULE),
        ("aws_instance.workload", "vpc_security_group_ids", "aws_security_group.edge2", ATTACH_RULE),
    ],
)  # fmt: skip
def test_a_resource_whose_name_only_starts_like_the_approved_one_fails(address, key, ref, rule):
    p = mutate(lambda p: _config(p, address)["expressions"].update({key: {"references": [f"{ref}.id", ref]}}))
    assert failed(p) == [rule]


def test_bucket_inline_policy_not_from_a_policy_document_fails():
    def change(p):
        p["configuration"]["root_module"]["resources"].append(
            {"address": "aws_s3_bucket.trail", "mode": "managed", "type": "aws_s3_bucket",
             "expressions": {"policy": {"constant_value": '{"Statement": []}'}}}
        )  # fmt: skip

    assert failed(mutate(change)) == [IAM_RULE]


def test_bucket_inline_policy_with_a_foreign_principal_fails():
    foreign = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
                              "Principal": {"AWS": "arn:aws:iam::999999999999:root"}}]}  # fmt: skip
    p = mutate(lambda p: p["resource_changes"].append(
        rc("aws_s3_bucket.trail", "aws_s3_bucket", {"policy": json.dumps(foreign), "tags_all": TAGS})))  # fmt: skip
    assert failed(p) == [IAM_RULE]


@pytest.mark.parametrize(
    "principal",
    [{"Service": "cloudtrail.amazonaws.com"}, {"AWS": ROOT}, {"Service": "lambda.amazonaws.com"}],
)
def test_role_trust_allows_only_ec2_or_the_github_identity(principal):
    # cloudtrail and the account root are fine in a key policy, not in a trust
    def change(p):
        _, d = _prior_doc(p, "data.aws_iam_policy_document.verifier_assume")
        d["Statement"].append({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": principal})
        _set_prior_doc(p, "data.aws_iam_policy_document.verifier_assume", d)

    assert failed(mutate(change)) == [IAM_RULE]


@pytest.mark.parametrize(
    "resource,ok",
    [
        ("arn:aws:s3:::*", False),  # every bucket
        ("arn:aws:s3:::blueforge*", False),  # also matches blueforgeX-other
        ("arn:aws:s3:::someone-else/*", False),
        ("arn:aws:logs:*:*:log-group:/blueforge/app:*", False),
        ("arn:aws:kms:ap-southeast-1:999999999999:key/x", False),  # another account
        ("arn:aws:s3:::blueforge-*", True),  # the verifier's real grant
        ("arn:aws:s3:::blueforge-ansible-x/*", True),
        (f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/blueforge/app:*", True),
    ],
)
def test_identity_policy_resources_stay_in_the_lab(resource, ok):
    def change(p):
        st = _config(p, "data.aws_iam_policy_document.verifier")["expressions"]["statement"][0]
        st["actions"]["constant_value"] = ["s3:GetObject"]
        st["resources"] = {"constant_value": [resource]}

    assert failed(mutate(change)) == ([] if ok else [IAM_RULE])


@pytest.mark.parametrize(
    "condition,ok",
    [
        ({"StringEquals": {"aws:SourceAccount": "999999999999"}}, False),
        ({"ArnLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-southeast-1:999999999999:alarm:*"}}, False),
        ({"ArnLike": {"aws:SourceArn": "arn:aws:cloudwatch:*:*:alarm:*"}}, False),
        ({"StringEquals": {"aws:SourceAccount": ACCOUNT}}, True),
        ({"ArnLike": {"aws:SourceArn": f"arn:aws:cloudwatch:{REGION}:{ACCOUNT}:alarm:blueforge-x"}}, True),
    ],
)
def test_service_grants_act_only_for_this_account(condition, ok):
    def change(p):
        _, d = _prior_doc(p, "data.aws_iam_policy_document.kms")
        grant = {"Effect": "Allow", "Action": "kms:GenerateDataKey*", "Resource": "*"}
        d["Statement"].append(grant | {"Principal": {"Service": "cloudwatch.amazonaws.com"}, "Condition": condition})
        _set_prior_doc(p, "data.aws_iam_policy_document.kms", d)

    assert failed(mutate(change)) == ([] if ok else [IAM_RULE])


def test_terraform_source_check(tmp_path):
    from pathlib import Path

    real = Path(__file__).parents[2] / "infra/terraform"
    assert source_problems(real) == []
    (tmp_path / "a.tf").write_text(
        'resource "aws_sns_topic_policy" "x" {\n'
        '  policy = replace(data.aws_iam_policy_document.alerts.json, "a", "b")\n'
        "}\n"
        'data "aws_iam_policy_document" "y" {\n'
        '  dynamic "statement" {\n'
        "    for_each = var.extra\n"
        "  }\n"
        "}\n"
        'resource "aws_iam_role" "r" {\n'
        "  assume_role_policy = data.aws_iam_policy_document.y.json # comment\n"
        "}\n"
    )
    assert [x.split(": ", 1)[0] for x in source_problems(tmp_path) if x.startswith("a.tf")] == ["a.tf:2", "a.tf:5"]


def _state(*resources):
    return {"values": {"root_module": {"resources": list(resources)}}}


def _res(address, typ, values):
    return {"address": address, "mode": "managed", "type": typ, "values": values}


def test_applied_policies_are_checked_as_aws_received_them():
    good = _state(
        _res("aws_kms_key.lab", "aws_kms_key", {"policy": json.dumps(KMS_RENDERED)}),
        _res("aws_iam_role.verifier", "aws_iam_role", {"assume_role_policy": json.dumps(TRUST_RENDERED)}),
    )
    run = lambda s: review_state(s, account_id=ACCOUNT, region=REGION, github=GITHUB)  # noqa: E731
    assert [ok for _, ok, _ in run(good)] == [True]

    foreign = copy.deepcopy(good)
    bucket = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
                             "Principal": {"AWS": "arn:aws:iam::999999999999:root"}}]}  # fmt: skip
    foreign["values"]["root_module"]["resources"].append(
        _res("aws_s3_bucket_policy.trail", "aws_s3_bucket_policy", {"policy": json.dumps(bucket)})
    )
    ((_, ok, detail),) = run(foreign)
    assert not ok and "999999999999" in detail

    assert [ok for _, ok, _ in run(_state())] == [False]  # nothing to check is not a pass


# --- review 5: source scan bound to the plan, state coverage, scope parsing ---


def test_source_scan_reads_whole_lines_and_ignores_comments(tmp_path):
    (tmp_path / "a.tf").write_text(
        'resource "aws_sqs_queue_policy" "q" { policy = jsonencode({}) }\n'
        'resource "aws_sns_topic_policy" "t" {\n'
        "  policy = data.aws_iam_policy_document.alerts.json // reviewed document\n"
        "  /* policy = jsonencode({})\n"
        '     dynamic "x" {} */\n'
        "}\n"
    )
    assert [x.split(": ", 1)[0] for x in source_problems(tmp_path) if x.startswith("a.tf")] == ["a.tf:1"]


def test_json_configuration_is_refused(tmp_path):
    (tmp_path / "a.tf").write_text('data "aws_partition" "current" {}\n')
    (tmp_path / "extra.tf.json").write_text("{}")
    assert any("JSON configuration" in x for x in source_problems(tmp_path))


def test_plan_from_another_source_tree_is_refused(tmp_path):
    from pathlib import Path

    real = Path(__file__).parents[2] / "infra/terraform"
    from blueforge.plan_review import source_addresses

    addresses = source_addresses(real)
    plan = {"configuration": {"root_module": {"resources": [{"address": a} for a in sorted(addresses)]}}}
    assert source_problems(real, plan) == []
    plan["configuration"]["root_module"]["resources"].append({"address": "aws_iam_role.extra"})
    assert [x for x in source_problems(real, plan) if "differs" in x]


def test_account_must_be_the_arn_account_field():
    def change(p):
        st = _config(p, "data.aws_iam_policy_document.verifier")["expressions"]["statement"][0]
        st["actions"]["constant_value"] = ["s3:GetObject"]
        st["resources"] = {"constant_value": [f"arn:aws:s3:::other:{ACCOUNT}:object"]}

    assert failed(mutate(change)) == [IAM_RULE]


@pytest.mark.parametrize("operator", ["StringNotEquals", "ArnNotLike", "StringEqualsIfExists"])
def test_negated_or_optional_source_conditions_fail(operator):
    def change(p):
        _, d = _prior_doc(p, "data.aws_iam_policy_document.kms")
        grant = {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}
        d["Statement"].append(
            grant
            | {"Principal": {"Service": "sns.amazonaws.com"}, "Condition": {operator: {"aws:SourceAccount": ACCOUNT}}}
        )
        _set_prior_doc(p, "data.aws_iam_policy_document.kms", d)

    assert failed(mutate(change)) == [IAM_RULE]


@pytest.mark.parametrize(
    "extra",
    [
        _res("aws_sqs_queue_policy.q", "aws_sqs_queue_policy", {"policy": ""}),  # required policy missing
        _res("aws_lambda_function.f", "aws_lambda_function", {}),
        _res("aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment",
             {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
    ],
)  # fmt: skip
def test_state_review_covers_missing_policies_types_and_attachments(extra):
    state = _state(_res("aws_kms_key.lab", "aws_kms_key", {"policy": json.dumps(KMS_RENDERED)}), extra)
    ((_, ok, _),) = review_state(state, account_id=ACCOUNT, region=REGION, github=GITHUB)
    assert not ok


# --- review 6: deployment blockers ---


@pytest.mark.parametrize("operator", ["ForAllValues:StringEquals", "ForAnyValue:StringEquals", "Null"])
def test_set_operators_on_source_conditions_fail(operator):
    def change(p):
        _, d = _prior_doc(p, "data.aws_iam_policy_document.kms")
        grant = {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}
        d["Statement"].append(
            grant
            | {"Principal": {"Service": "sns.amazonaws.com"}, "Condition": {operator: {"aws:SourceAccount": ACCOUNT}}}
        )
        _set_prior_doc(p, "data.aws_iam_policy_document.kms", d)

    assert failed(mutate(change)) == [IAM_RULE]


@pytest.mark.parametrize(
    "refs,ok",
    [
        (["aws_s3_bucket.transfer.arn", "aws_s3_bucket.transfer"], False),  # not a resource of this configuration
        (["var.other_bucket"], False),
        (["each.value"], False),  # a for_each value is not resolved by the gate
        (["data.aws_s3_bucket.someone.arn"], False),
        (["aws_kms_key.lab.arn", "aws_kms_key.lab", "local.account_id"], True),
    ],
)
def test_unrendered_identity_policy_resources_come_from_the_lab(refs, ok):
    def change(p):
        st = _config(p, "data.aws_iam_policy_document.runtime")["expressions"]["statement"][0]
        st["resources"] = {"references": refs}

    assert failed(mutate(change)) == ([] if ok else [IAM_RULE])


@pytest.mark.parametrize(
    "test,values,ok",
    [
        ("ArnEquals", {"references": ["aws_kms_key.lab.arn", "aws_kms_key.lab"]}, True),
        ("ArnEquals", {"references": ["var.foreign_rule_arn"]}, False),
        ("ForAllValues:StringEquals", {"references": ["local.account_id"]}, False),
        ("StringEquals", {"constant_value": ["999999999999"]}, False),
    ],
)
def test_unrendered_service_grant_conditions_stay_in_the_lab(test, values, ok):
    def change(p):
        st = _config(p, "data.aws_iam_policy_document.kms")["expressions"]["statement"][0]
        st["principals"] = [
            {"type": {"constant_value": "Service"}, "identifiers": {"constant_value": ["sns.amazonaws.com"]}}
        ]
        st["condition"] = [
            {"test": {"constant_value": test}, "variable": {"constant_value": "aws:SourceArn"}, "values": values}
        ]
        _prior_doc(p, "data.aws_iam_policy_document.kms")  # rendered copy removed below
        root = p["prior_state"]["values"]["root_module"]["resources"]
        root[:] = [r for r in root if r.get("address") != "data.aws_iam_policy_document.kms"]

    assert failed(mutate(change)) == ([] if ok else [IAM_RULE])


def test_lab_locals_must_keep_their_definitions(tmp_path):
    from pathlib import Path

    real = Path(__file__).parents[2] / "infra/terraform"
    for f in real.glob("*.tf"):
        (tmp_path / f.name).write_text(f.read_text())
    assert source_problems(tmp_path) == []
    main = tmp_path / "main.tf"
    main.write_text(
        main.read_text().replace(
            "account_id = data.aws_caller_identity.current.account_id", 'account_id = "999999999999"'
        )
    )
    assert [x for x in source_problems(tmp_path) if x.startswith("local.account_id")]


SG_ID = "sg-edge"


def _exposure_state(*extra):
    return _state(
        _res("aws_kms_key.lab", "aws_kms_key", {"policy": json.dumps(KMS_RENDERED)}),
        _res("aws_security_group.edge", "aws_security_group", {"id": SG_ID, "ingress": [], "egress": []}),
        _res("aws_vpc_security_group_ingress_rule.https", "aws_vpc_security_group_ingress_rule",
             {"security_group_id": SG_ID, "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": CIDR}),
        _res("aws_instance.workload", "aws_instance",
             {"instance_type": "t3a.small", "metadata_options": [{"http_tokens": "required"}], "key_name": "",
              "vpc_security_group_ids": [SG_ID], "iam_instance_profile": "blueforge-runtime"}),
        *extra,
    )  # fmt: skip


def _state_ok(state, **kw):
    ((_, ok, detail),) = review_state(state, account_id=ACCOUNT, region=REGION, github=GITHUB, cidrs=[CIDR], **kw)
    return ok, detail


@pytest.mark.parametrize(
    "extra",
    [
        _res("aws_vpc_security_group_ingress_rule.ssh", "aws_vpc_security_group_ingress_rule",
             {"security_group_id": SG_ID, "ip_protocol": "tcp", "from_port": 22, "to_port": 22,
              "cidr_ipv4": "0.0.0.0/0"}),
        _res("aws_security_group.canary", "aws_security_group",
             {"id": "sg-c", "ingress": [{"protocol": "tcp", "from_port": 443, "to_port": 443,
                                         "cidr_blocks": [CIDR]}], "egress": []}),
        _res("aws_iam_role.runtime", "aws_iam_role",
             {"assume_role_policy": json.dumps({"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                               "Principal": {"Service": "ec2.amazonaws.com"}}]}),
              "managed_policy_arns": ["arn:aws:iam::aws:policy/AdministratorAccess"]}),
    ],
)  # fmt: skip
def test_state_review_covers_exposure_and_role_attachments(extra):
    assert _state_ok(_exposure_state())[0]
    ok, _ = _state_ok(_exposure_state(extra))
    assert not ok


def test_state_review_requires_every_source_resource():
    state = _exposure_state()
    addresses = {r["address"] for r in state["values"]["root_module"]["resources"]}
    assert _state_ok(state, expected=addresses)[0]
    ok, detail = _state_ok(state, expected=addresses | {"aws_sqs_queue_policy.drill_alerts"})
    assert not ok and "missing from the state" in detail
    # an existing account provider is used instead of the lab's (count 0)
    assert _state_ok(state, expected=addresses | {"aws_iam_openid_connect_provider.github"})[0]


def test_default_topic_policy_read_at_creation_is_not_a_false_rejection():
    topic = "arn:aws:sns:ap-southeast-1:111122223333:blueforge-alerts"
    default = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "SNS:Publish",
                "Resource": topic,
                "Condition": {"StringEquals": {"AWS:SourceOwner": ACCOUNT}},
            }
        ]
    }
    reviewed = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                               "Action": "sns:Publish", "Resource": topic}]}  # fmt: skip
    topic_res = _res("aws_sns_topic.alerts", "aws_sns_topic", {"arn": topic, "policy": json.dumps(default)})
    assert not _state_ok(_exposure_state(topic_res))[0]  # no policy resource: the default is what AWS holds
    policy_res = _res(
        "aws_sns_topic_policy.alerts", "aws_sns_topic_policy", {"arn": topic, "policy": json.dumps(reviewed)}
    )
    assert _state_ok(_exposure_state(topic_res, policy_res))[0]


def test_refreshed_role_listing_its_own_policy_resource_is_not_a_false_rejection():
    ec2_trust = json.dumps(
        {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}}]}
    )
    grant = json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "logs:PutLogEvents",
                    "Resource": f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/blueforge/api:*",
                }
            ]
        }
    )
    inline = [{"name": "logs-and-transfer", "policy": grant}]
    role = _res(
        "aws_iam_role.runtime",
        "aws_iam_role",
        {"name": "blueforge-runtime", "assume_role_policy": ec2_trust, "inline_policy": inline},
    )
    policy = _res(
        "aws_iam_role_policy.runtime",
        "aws_iam_role_policy",
        {"role": "blueforge-runtime", "name": "logs-and-transfer", "policy": grant},
    )
    assert _state_ok(_exposure_state(role, policy))[0]
    assert not _state_ok(_exposure_state(role))[0]  # an inline policy with no reviewed resource still fails


# --- review 7 ---


def test_managed_policy_only_on_the_runtime_role():
    def change(p):
        p["configuration"]["root_module"]["resources"].append(
            {"address": "aws_iam_role_policy_attachment.verifier_ssm", "mode": "managed",
             "type": "aws_iam_role_policy_attachment",
             "expressions": {"role": {"references": ["aws_iam_role.verifier.name", "aws_iam_role.verifier"]}}}
        )  # fmt: skip

    assert failed(mutate(change)) == [IAM_RULE]
    ssm = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    ok_att = _res("aws_iam_role_policy_attachment.runtime_ssm", "aws_iam_role_policy_attachment",
                  {"policy_arn": ssm, "role": "blueforge-runtime"})  # fmt: skip
    bad_att = _res("aws_iam_role_policy_attachment.verifier_ssm", "aws_iam_role_policy_attachment",
                   {"policy_arn": ssm, "role": "blueforge-verifier"})  # fmt: skip
    assert _state_ok(_exposure_state(ok_att))[0]
    assert not _state_ok(_exposure_state(bad_att))[0]


def test_state_review_refuses_a_world_open_approved_cidr_and_another_profile():
    ((_, ok, detail),) = review_state(_exposure_state(), account_id=ACCOUNT, region=REGION, github=GITHUB,
                                      cidrs=[CIDR, "0.0.0.0/0"])  # fmt: skip
    assert not ok and "0.0.0.0/0" in detail
    state = _exposure_state()
    inst = next(r for r in state["values"]["root_module"]["resources"] if r["type"] == "aws_instance")
    inst["values"]["iam_instance_profile"] = "blueforge-verifier"
    assert not _state_ok(state)[0]
