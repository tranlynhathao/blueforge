"""Plan review rules, on synthetic plan JSON shaped like `terraform show -json`."""

import copy

from blueforge.plan_review import review

ACCOUNT, REGION, CIDR = "111122223333", "ap-southeast-1", "203.0.113.10/32"
TAGS = {"Project": "blueforge"}


def rc(address, typ, after, actions=("create",)):
    return {"address": address, "mode": "managed", "type": typ, "change": {"actions": list(actions), "after": after}}


GOOD = {
    "variables": {"account_id": {"value": ACCOUNT}, "region": {"value": REGION}},
    "configuration": {
        "provider_config": {"aws": {"expressions": {"allowed_account_ids": {"references": ["var.account_id"]}}}}
    },
    "resource_changes": [
        rc('aws_vpc_security_group_ingress_rule.https["x"]', "aws_vpc_security_group_ingress_rule",
           {"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": CIDR, "tags_all": TAGS}),
        rc("aws_instance.workload", "aws_instance",
           {"instance_type": "t3a.small", "metadata_options": [{"http_tokens": "required"}],
            "key_name": None, "tags_all": TAGS}),
        rc("aws_kms_alias.lab", "aws_kms_alias", {"name": "alias/blueforge"}),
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
