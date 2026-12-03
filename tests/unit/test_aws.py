"""AWS check logic against stubbed AWS responses (botocore Stubber).

These tests prove how the checks decide; they are not cloud evidence. A cloud
PASS exists only in a run recorded against the real lab account."""

import datetime as dt
import json
from pathlib import Path

import boto3
import pytest
from botocore.stub import ANY, Stubber

from blueforge.context import RunContext
from blueforge.evidence import EvidenceStore, new_run_id
from blueforge.model import CheckOutcome, Status
from blueforge.redact import Redactor
from blueforge.runner import execute_control
from blueforge.spec import Control

ACCOUNT = "111122223333"
VERIFIER = f"arn:aws:sts::{ACCOUNT}:assumed-role/blueforge-verifier/gha"


class FakeSession:
    def __init__(self):
        self.clients = {}
        self.stubs = {}

    def client(self, name):
        if name not in self.clients:
            c = boto3.client(name, region_name="ap-southeast-1", aws_access_key_id="x", aws_secret_access_key="x")
            st = Stubber(c)
            st.activate()
            self.clients[name], self.stubs[name] = c, st
        return self.clients[name]

    def stub(self, name):
        self.client(name)
        return self.stubs[name]


@pytest.fixture
def aws(tmp_path: Path):
    env = {
        "kind": "aws",
        "aws": {"account_id": ACCOUNT, "region": "ap-southeast-1", "allowed_https_cidrs": ["203.0.113.10/32"]},
    }
    ctx = RunContext(env_name="aws", env=env, repo_root=tmp_path, redactor=Redactor())
    sess = FakeSession()
    ctx._aws_session = sess
    ctx._aws_identity = {"Account": ACCOUNT, "Arn": VERIFIER, "UserId": "x"}
    store = EvidenceStore(tmp_path / "runs", new_run_id("test"), Redactor())
    store.create()
    return ctx, sess, store


def run(aws, check_type, params, cid="AWS-999"):
    ctx, _, store = aws
    return execute_control(ctx, Control(cid, "t", "iam", "high", ("aws",), "r", check_type, params), store)


def sg(name, gid, ingress=(), egress=(), tags=None, vpc="vpc-1"):
    return {
        "GroupName": name,
        "GroupId": gid,
        "VpcId": vpc,
        "Description": "d",
        "OwnerId": ACCOUNT,
        "IpPermissions": list(ingress),
        "IpPermissionsEgress": list(egress),
        "Tags": [{"Key": k, "Value": v} for k, v in (tags or {"Project": "blueforge"}).items()],
    }


def https(cidr):
    return {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": cidr}]}


def stub_groups(sess, edge_ingress, canary_ingress=(), canary_enis=(), default_rules=()):
    ec2 = sess.stub("ec2")
    ec2.add_response(
        "describe_security_groups",
        {
            "SecurityGroups": [
                sg("blueforge-edge", "sg-edge", edge_ingress),
                sg("blueforge-canary", "sg-can", canary_ingress),
            ]
        },
    )
    ec2.add_response("describe_security_groups", {"SecurityGroups": [sg("default", "sg-def", default_rules, tags={})]})
    ec2.add_response(
        "describe_network_interfaces", {"NetworkInterfaces": [{"NetworkInterfaceId": e} for e in canary_enis]}
    )


PARAMS = {"edge_group": "blueforge-edge", "canary_group": "blueforge-canary", "https_port": 443}


def test_security_groups_pass_with_https_from_approved_cidr_only(aws):
    stub_groups(aws[1], [https("203.0.113.10/32")])
    assert run(aws, "aws_security_groups", PARAMS).status == Status.PASS


@pytest.mark.parametrize(
    "edge, canary, enis",
    [
        ([https("0.0.0.0/0")], [], []),  # Internet-wide HTTPS
        (
            [
                https("203.0.113.10/32"),
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.10/32"}]},
            ],
            [],
            [],
        ),
        ([https("203.0.113.10/32")], [https("192.0.2.0/32")], []),  # canary left with a rule
        ([https("203.0.113.10/32")], [], ["eni-1"]),  # canary attached
    ],
)
def test_security_groups_fail_on_exposure(aws, edge, canary, enis):
    stub_groups(aws[1], edge, canary, enis)
    assert run(aws, "aws_security_groups", PARAMS).status == Status.FAIL


def test_dry_run_denial(aws):
    from botocore.exceptions import ClientError  # noqa: F401

    ctx, sess, _ = aws
    ec2 = sess.stub("ec2")
    ec2.add_response("describe_security_groups", {"SecurityGroups": [sg("blueforge-canary", "sg-can")]})
    ec2.add_response("describe_security_groups", {"SecurityGroups": []})
    ec2.add_client_error(
        "authorize_security_group_ingress", service_error_code="UnauthorizedOperation", http_status_code=403
    )
    ec2.add_client_error("run_instances", service_error_code="DryRunOperation", http_status_code=412)
    r = run(
        aws,
        "aws_dry_run_denial",
        {
            "as_role": "blueforge-verifier",
            "canary_group": "blueforge-canary",
            "actions": ["authorize_canary_ingress", "run_instances"],
        },
    )
    assert r.status == Status.FAIL  # run_instances would have been allowed
    assert [o["ok"] for o in r.observations] == [True, False]


def test_dry_run_denial_not_tested_for_other_roles(aws):
    ctx = aws[0]
    ctx._aws_identity = {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/Admin/me"}
    r = run(
        aws,
        "aws_dry_run_denial",
        {"as_role": "blueforge-verifier", "canary_group": "blueforge-canary", "actions": ["run_instances"]},
    )
    assert r.status == Status.NOT_TESTED


def test_identity_fails_for_root_and_iam_users(aws):
    ctx = aws[0]
    ctx._aws_identity = {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:root"}
    assert run(aws, "aws_identity", {}).status == Status.FAIL
    ctx._aws_identity = {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/deployer"}
    assert run(aws, "aws_identity", {}).status == Status.FAIL
    ctx._aws_identity = {"Account": ACCOUNT, "Arn": VERIFIER}
    assert run(aws, "aws_identity", {"expect_role": "blueforge-verifier"}).status == Status.PASS


def test_session_refuses_a_different_account(tmp_path, monkeypatch):
    from blueforge.checks import aws as awsmod

    class S:
        def __init__(self, **kw):
            pass

        def client(self, name):
            c = boto3.client("sts", region_name="ap-southeast-1", aws_access_key_id="x", aws_secret_access_key="x")
            st = Stubber(c)
            st.add_response(
                "get_caller_identity",
                {"Account": "999999999999", "Arn": "arn:aws:sts::999999999999:assumed-role/x/y", "UserId": "u"},
            )
            st.activate()
            return c

    monkeypatch.setattr(boto3, "Session", S)
    ctx = RunContext(
        env_name="aws", env={"kind": "aws", "aws": {"account_id": ACCOUNT}}, repo_root=tmp_path, redactor=Redactor()
    )
    with pytest.raises(RuntimeError, match="different AWS account"):
        awsmod.session(ctx)


def test_iam_simulation_maps_decisions(aws):
    iam = aws[1].stub("iam")
    for decision in ("allowed", "implicitDeny", "allowed"):
        iam.add_response(
            "simulate_principal_policy",
            {"EvaluationResults": [{"EvalActionName": "x:a", "EvalDecision": decision}]},
            {
                "PolicySourceArn": f"arn:aws:iam::{ACCOUNT}:role/blueforge-runtime",
                "ActionNames": ANY,
                "ResourceArns": ANY,
            },
        )
    r = run(
        aws,
        "aws_iam_simulation",
        {
            "role": "blueforge-runtime",
            "allow": [{"action": "logs:PutLogEvents"}, {"action": "ssm:UpdateInstanceInformation"}],
            "deny": [{"action": "iam:CreateUser"}],
        },
    )
    assert r.status == Status.FAIL  # second allow was denied, and the deny was allowed
    assert [o["ok"] for o in r.observations] == [True, False, False]


def _stub_detections(aws, tmp_path, pattern, actions_enabled=True, targets=None, alarm_extra=None, dlq=None):
    ctx, sess, _ = aws
    det = tmp_path / "detections"
    det.mkdir()
    det.joinpath("a.yaml").write_text(
        "id: DET-APP-001\nkind: threshold\nthreshold: 5\nwindow_seconds: 60\ncloudwatch:\n"
        "  filter_pattern: '{ $.event_type = \"authz.denied\" }'\n  metric_name: AuthzDenied\n"
    )
    det.joinpath("b.yaml").write_text(
        "id: DET-CLOUD-001\nkind: eventbridge\neventbridge_pattern:\n  source: [aws.ec2]\n"
    )
    sess.stub("cloudwatch").add_response(
        "describe_alarms",
        {
            "MetricAlarms": [
                {
                    "AlarmName": "blueforge-DET-APP-001",
                    "Threshold": 5.0,
                    "Period": 60,
                    "AlarmActions": [f"arn:aws:sns:ap-southeast-1:{ACCOUNT}:blueforge-alerts"],
                    "ActionsEnabled": actions_enabled,
                    "StateValue": "OK",
                    **(alarm_extra or {}),
                }
            ]
        },
    )
    sess.stub("logs").add_response(
        "describe_metric_filters",
        {
            "metricFilters": [
                {
                    "filterName": "blueforge-authz_denied",
                    "filterPattern": pattern,
                    "logGroupName": "/blueforge/api",
                    "metricTransformations": [
                        {"metricName": "AuthzDenied", "metricNamespace": "BlueForge", "metricValue": "1"}
                    ],
                }
            ]
        },
    )
    ev = sess.stub("events")
    ev.add_response(
        "describe_rule",
        {"Name": "blueforge-det-cloud-001", "EventPattern": json.dumps({"source": ["aws.ec2"]}), "State": "ENABLED"},
    )
    if targets is None:
        targets = [
            f"arn:aws:sns:ap-southeast-1:{ACCOUNT}:blueforge-alerts",
            f"arn:aws:logs:ap-southeast-1:{ACCOUNT}:log-group:/blueforge/events:*",
        ]
    listed = [{"Id": str(i), "Arn": a} for i, a in enumerate(targets)]
    if dlq:
        listed[0]["DeadLetterConfig"] = {"Arn": dlq}
    ev.add_response("list_targets_by_rule", {"Targets": listed})
    r = run(aws, "aws_detection_sync", {"name_prefix": "blueforge"})
    return r, [o["name"] for o in r.observations if not o["ok"]]


GOOD_PATTERN = '{ $.event_type = "authz.denied" }'


def test_detection_sync_passes_when_deployed_matches_source(aws, tmp_path):
    r, failed = _stub_detections(aws, tmp_path, GOOD_PATTERN)
    assert failed == [] and r.status == Status.PASS


def test_detection_sync_detects_a_changed_pattern(aws, tmp_path):
    r, failed = _stub_detections(aws, tmp_path, '{ $.event_type = "authz.*" }')
    assert r.status == Status.FAIL and failed == ["DET-APP-001: metric filter pattern matches source"]


def test_detection_sync_fails_on_disabled_actions_or_foreign_targets(aws, tmp_path):
    _, failed = _stub_detections(
        aws, tmp_path, GOOD_PATTERN, actions_enabled=False, targets=["arn:aws:sns:ap-southeast-1:999999999999:other"]
    )
    assert failed == [
        "DET-APP-001: alarm actions enabled and notify only the lab alert topic",
        "DET-CLOUD-001: rule targets the lab sns destination",
        "DET-CLOUD-001: rule targets the lab logs destination",
        "DET-CLOUD-001: rule has no other targets",
    ]


LAB_TARGETS = [
    f"arn:aws:sns:ap-southeast-1:{ACCOUNT}:blueforge-alerts",
    f"arn:aws:logs:ap-southeast-1:{ACCOUNT}:log-group:/blueforge/events:*",
]


def test_detection_sync_fails_on_an_extra_target(aws, tmp_path):
    copy = "arn:aws:sqs:us-east-1:999999999999:copy"
    _, failed = _stub_detections(aws, tmp_path, GOOD_PATTERN, targets=[*LAB_TARGETS, copy])
    assert failed == ["DET-CLOUD-001: rule has no other targets"]


def test_detection_sync_fails_on_a_same_named_topic_in_another_account(aws, tmp_path):
    other = "arn:aws:sns:ap-southeast-1:999999999999:blueforge-alerts"
    _, failed = _stub_detections(aws, tmp_path, GOOD_PATTERN, targets=[other, LAB_TARGETS[1]])
    assert failed == ["DET-CLOUD-001: rule targets the lab sns destination", "DET-CLOUD-001: rule has no other targets"]


def test_detection_sync_fails_when_recovery_actions_notify_elsewhere(aws, tmp_path):
    other = "arn:aws:sns:ap-southeast-1:999999999999:copy"
    _, failed = _stub_detections(aws, tmp_path, GOOD_PATTERN, alarm_extra={"OKActions": [other]})
    assert failed == ["DET-APP-001: alarm actions enabled and notify only the lab alert topic"]


def test_detection_sync_accepts_recovery_actions_to_the_lab_topic(aws, tmp_path):
    lab = f"arn:aws:sns:ap-southeast-1:{ACCOUNT}:blueforge-alerts"
    _, failed = _stub_detections(aws, tmp_path, GOOD_PATTERN, alarm_extra={"InsufficientDataActions": [lab]})
    assert failed == []


def test_detection_sync_fails_on_a_dead_letter_destination(aws, tmp_path):
    _, failed = _stub_detections(aws, tmp_path, GOOD_PATTERN, dlq="arn:aws:sqs:us-east-1:999999999999:dlq")
    assert failed == ["DET-CLOUD-001: no dead-letter destination on the targets"]


def test_cloudtrail_stale_delivery_fails(aws):
    ct = aws[1].stub("cloudtrail")
    ct.add_response(
        "describe_trails",
        {
            "trailList": [
                {
                    "Name": "blueforge",
                    "TrailARN": "arn:aws:cloudtrail:x:1:trail/blueforge",
                    "LogFileValidationEnabled": True,
                    "KmsKeyId": "k",
                }
            ]
        },
    )
    ct.add_response(
        "get_trail_status", {"IsLogging": True, "LatestDeliveryTime": dt.datetime.now(dt.UTC) - dt.timedelta(hours=5)}
    )
    r = run(aws, "aws_cloudtrail", {"trail": "blueforge", "max_delivery_age_minutes": 60})
    assert r.status == Status.FAIL


def test_cloud_drill_refuses_an_attached_canary(aws):
    from blueforge.aws_drills import drill_cloud_change
    from blueforge.drills import Timeline

    ctx, sess, store = aws
    ctx.env["aws"]["drill"] = {"alert_queue_url": "https://sqs.ap-southeast-1.amazonaws.com/1/q"}
    ec2 = sess.stub("ec2")
    ec2.add_response(
        "describe_security_groups",
        {
            "SecurityGroups": [
                sg("blueforge-canary", "sg-can", tags={"Project": "blueforge", "Purpose": "detection-drill"})
            ]
        },
    )
    ec2.add_response("describe_security_groups", {"SecurityGroups": []})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-workload"}]})
    with pytest.raises(RuntimeError, match="refusing"):
        drill_cloud_change(ctx, store, Timeline(), CheckOutcome())
    ec2.assert_no_pending_responses()  # no authorize call was queued or made


def test_account_and_cidr_are_redacted(tmp_path):
    from blueforge.context import load_environment

    envdir = tmp_path / "environments"
    envdir.mkdir()
    envdir.joinpath("aws.yaml").write_text(
        f"kind: aws\naws:\n  account_id: '{ACCOUNT}'\n  allowed_https_cidrs: ['203.0.113.10/32']\n"
    )
    ctx = load_environment("aws", tmp_path)
    text = ctx.redactor.redact(f"arn:aws:iam::{ACCOUNT}:role/x from 203.0.113.10/32 and 203.0.113.10")
    assert ACCOUNT not in text and "203.0.113.10" not in text


def test_prowler_account_level_findings_block_unless_accepted():
    from blueforge.checks.aws import evaluate_prowler

    findings = [
        {
            "status_code": "FAIL",
            "severity": "Critical",
            "metadata": {"event_code": "iam_root_mfa_enabled"},
            "resources": [{"uid": "arn:aws:iam::1:root"}],
        },
        {
            "status_code": "FAIL",
            "severity": "High",
            "metadata": {"event_code": "ec2_sg_open"},
            "resources": [{"uid": "sg-1", "name": "blueforge-edge"}],
        },
        {"status_code": "PASS", "severity": "High", "metadata": {"event_code": "x"}},
        {"status_code": "FAIL", "severity": "Low", "metadata": {"event_code": "y"}, "resources": [{"uid": "r"}]},
    ]
    rows, blocking = evaluate_prowler(findings, ["critical", "high"], [])
    assert len(rows) == 3 and {r["check_id"] for r in blocking} == {"iam_root_mfa_enabled", "ec2_sg_open"}
    _, blocking = evaluate_prowler(findings, ["critical", "high"], [{"check_id": "ec2_sg_open", "reason": "r"}])
    assert [r["check_id"] for r in blocking] == ["iam_root_mfa_enabled"]


def _stub_empty_account(
    sess, kms_state=None, role_exists=False, volume=False, orphan_key=False, oidc_tags=None, oidc_tag_pages=None
):
    ec2 = sess.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": []})
    ec2.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "State": "available"}] if volume else []})
    ec2.add_response("describe_addresses", {"Addresses": []})
    ec2.add_response("describe_snapshots", {"Snapshots": []})
    ec2.add_response("describe_vpcs", {"Vpcs": []})
    ec2.add_response("describe_security_groups", {"SecurityGroups": []})
    sess.stub("s3").add_response("list_buckets", {"Buckets": [{"Name": "someone-else-bucket"}]})
    sess.stub("logs").add_response("describe_log_groups", {"logGroups": []})
    kms = sess.stub("kms")
    if kms_state:
        kms.add_response("list_aliases", {"Aliases": [{"AliasName": "alias/blueforge", "TargetKeyId": "k" * 36}]})
        kms.add_response("describe_key", {"KeyMetadata": {"KeyId": "k" * 36, "KeyState": kms_state}})
    else:
        kms.add_response("list_aliases", {"Aliases": [{"AliasName": "alias/other", "TargetKeyId": "x" * 36}]})
    sess.stub("sns").add_response("list_topics", {"Topics": []})
    sess.stub("sqs").add_response("list_queues", {})
    sess.stub("cloudtrail").add_response("describe_trails", {"trailList": []})
    sess.stub("events").add_response("list_rules", {"Rules": []})
    sess.stub("cloudwatch").add_response("describe_alarms", {"MetricAlarms": []})
    iam = sess.stub("iam")
    if role_exists:
        role = {
            "Path": "/",
            "RoleName": "blueforge-runtime",
            "RoleId": "AROAEXAMPLEEXAMPLE01",
            "Arn": f"arn:aws:iam::{ACCOUNT}:role/blueforge-runtime",
            "CreateDate": dt.datetime(2026, 12, 6),
        }
        iam.add_response("get_role", {"Role": role})
    else:
        iam.add_client_error("get_role", service_error_code="NoSuchEntity", http_status_code=404)
    iam.add_client_error("get_role", service_error_code="NoSuchEntity", http_status_code=404)
    iam.add_client_error("get_instance_profile", service_error_code="NoSuchEntity", http_status_code=404)
    if oidc_tags is None:
        iam.add_response("list_open_id_connect_providers", {"OpenIDConnectProviderList": []})
    else:
        provider = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
        iam.add_response("list_open_id_connect_providers", {"OpenIDConnectProviderList": [{"Arn": provider}]})
        pages = oidc_tag_pages or [oidc_tags]
        for i, page in enumerate(pages):
            more = {"IsTruncated": True, "Marker": f"m{i}"} if i < len(pages) - 1 else {}
            iam.add_response(
                "list_open_id_connect_provider_tags",
                {"Tags": [{"Key": k, "Value": v} for k, v in page.items()], **more},
                {"OpenIDConnectProviderArn": provider, **({"Marker": f"m{i - 1}"} if i else {})},
            )
    tagged = [{"ResourceARN": f"arn:aws:kms:ap-southeast-1:{ACCOUNT}:key/{'k' * 36}"}] if kms_state else []
    if orphan_key:
        tagged.append({"ResourceARN": f"arn:aws:kms:ap-southeast-1:{ACCOUNT}:key/{'o' * 36}"})
    sess.stub("resourcegroupstaggingapi").add_response("get_resources", {"ResourceTagMappingList": tagged})
    if orphan_key:
        kms.add_response("describe_key", {"KeyMetadata": {"KeyId": "o" * 36, "KeyState": "Enabled"}})


def test_leftovers_find_an_enabled_key_whose_alias_was_deleted(aws):
    from blueforge.aws_teardown import blocking, find_leftovers

    _stub_empty_account(aws[1], orphan_key=True)
    found = find_leftovers(aws[0])
    assert [(f["kind"], f["billable"]) for f in blocking(found)] == [("kms-key", True)]
    aws[1].stub("kms").assert_no_pending_responses()


def test_leftovers_clean_account_and_pending_key(aws):
    from blueforge.aws_teardown import blocking, find_leftovers

    _stub_empty_account(aws[1], kms_state="PendingDeletion")
    found = find_leftovers(aws[0])
    assert [f["kind"] for f in found] == ["kms-key"] and not blocking(found)


def test_leftovers_block_on_an_oidc_provider_the_lab_created(aws):
    from blueforge.aws_teardown import blocking, find_leftovers

    _stub_empty_account(aws[1], oidc_tags={"Project": "blueforge"})
    found = find_leftovers(aws[0])
    assert [f["kind"] for f in blocking(found)] == ["iam-oidc-provider-lab"]


def test_leftovers_read_every_page_of_oidc_provider_tags(aws):
    from blueforge.aws_teardown import blocking, find_leftovers

    _stub_empty_account(aws[1], oidc_tags={}, oidc_tag_pages=[{"Owner": "x"}, {"Project": "blueforge"}])
    found = find_leftovers(aws[0])
    assert [f["kind"] for f in blocking(found)] == ["iam-oidc-provider-lab"]
    aws[1].stub("iam").assert_no_pending_responses()


def test_leftovers_list_but_keep_an_oidc_provider_that_predates_the_lab(aws):
    from blueforge.aws_teardown import blocking, find_leftovers

    _stub_empty_account(aws[1], oidc_tags={})
    found = find_leftovers(aws[0])
    assert [f["kind"] for f in found] == ["iam-oidc-provider"] and not blocking(found)


def test_leftovers_report_volume_enabled_key_and_role(aws):
    from blueforge.aws_teardown import blocking, find_leftovers

    _stub_empty_account(aws[1], kms_state="Enabled", role_exists=True, volume=True)
    found = find_leftovers(aws[0])
    assert {f["kind"] for f in blocking(found)} == {"ebs-volume", "kms-key", "iam-role"}
    assert {f["kind"] for f in found if f["billable"]} == {"ebs-volume", "kms-key"}


def _tcp(port, cidr="0.0.0.0/0", proto="tcp"):
    return {"IpProtocol": proto, "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}


@pytest.mark.parametrize(
    "egress, ok",
    [
        ([_tcp(443), _tcp(80)], True),
        ([_tcp(443), _tcp(80), _tcp(53, proto="udp")], False),  # DNS to outside resolvers
        ([{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}], False),  # all traffic
    ],
)
def test_edge_egress_stays_within_exception_scope(aws, egress, ok):
    ec2 = aws[1].stub("ec2")
    ec2.add_response(
        "describe_security_groups",
        {
            "SecurityGroups": [
                sg("blueforge-edge", "sg-edge", [https("203.0.113.10/32")], egress),
                sg("blueforge-canary", "sg-can"),
            ]
        },
    )
    ec2.add_response("describe_security_groups", {"SecurityGroups": [sg("default", "sg-def", tags={})]})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
    r = run(aws, "aws_security_groups", {**PARAMS, "egress_tcp_ports": [443, 80]})
    assert (r.status == Status.PASS) is ok


def test_prowler_stays_local_when_docker_runs_through_ssm(aws, monkeypatch):
    ctx = aws[0]
    ctx.env["docker"] = {"via": "ssm", "instance_id": "i-1", "output_bucket": "b"}
    with pytest.raises(ValueError, match="refusing to send environment"):
        ctx.run(["docker", "ps"], env={"AWS_SECRET_ACCESS_KEY": "x"})
    called = {}
    monkeypatch.setattr(ctx, "_run_docker_via_ssm", lambda *a, **k: called.setdefault("ssm", True))
    import subprocess

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kw: called.setdefault("local", argv) or subprocess.CompletedProcess(argv, 0, "", ""),
    )
    try:
        ctx.run(["docker", "version"], local=True, check_tool=False)
    except Exception:  # noqa: BLE001, S110 - only the routing decision matters here
        pass
    assert "ssm" not in called and called.get("local", [None])[0] == "docker"


def test_cloud_drill_cleans_up_when_the_change_response_is_lost(aws):
    """The authorize call fails after AWS may have applied it: cleanup still
    revokes the rule carrying this run's marker, and only that rule."""
    from botocore.exceptions import ClientError

    from blueforge.aws_drills import drill_cloud_change
    from blueforge.drills import Timeline

    ctx, sess, store = aws
    ctx.env["aws"]["drill"] = {"alert_queue_url": "https://sqs.ap-southeast-1.amazonaws.com/1/q"}
    canary = sg("blueforge-canary", "sg-can", tags={"Project": "blueforge", "Purpose": "detection-drill"})
    ec2, sqs = sess.stub("ec2"), sess.stub("sqs")
    ec2.add_response("describe_security_groups", {"SecurityGroups": [canary]})
    ec2.add_response("describe_security_groups", {"SecurityGroups": []})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
    sqs.add_response("receive_message", {})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": []})  # re-check right before
    ec2.add_response("describe_security_groups", {"SecurityGroups": [canary]})
    ec2.add_client_error("authorize_security_group_ingress", service_error_code="InternalError")
    ec2.add_response(
        "describe_security_group_rules",
        {
            "SecurityGroupRules": [
                {
                    "SecurityGroupRuleId": "sgr-drill",
                    "GroupId": "sg-can",
                    "IsEgress": False,
                    "Description": f"blueforge drill {store.run_id}",
                },
                {
                    "SecurityGroupRuleId": "sgr-other",
                    "GroupId": "sg-can",
                    "IsEgress": False,
                    "Description": "added by someone else",
                },
            ]
        },
    )
    ec2.add_response(
        "revoke_security_group_ingress", {"Return": True}, {"GroupId": "sg-can", "SecurityGroupRuleIds": ["sgr-drill"]}
    )
    ec2.add_response("describe_security_groups", {"SecurityGroups": [canary]})
    with pytest.raises(ClientError):
        drill_cloud_change(ctx, store, Timeline(), CheckOutcome())
    ec2.assert_no_pending_responses()


def test_cloud_drill_consumes_only_its_own_successful_alert(aws):
    """A full drill against stubbed AWS: the queue also holds another group's
    alert and an alert for a failed call with this run's marker; only the
    drill's own alert for the successful change is counted and deleted."""
    import json as _json

    from blueforge.aws_drills import drill_cloud_change
    from blueforge.drills import Timeline

    ctx, sess, store = aws
    queue = "https://sqs.ap-southeast-1.amazonaws.com/1/q"
    ctx.env["aws"]["drill"] = {"alert_queue_url": queue, "timeout_seconds": 60}
    marker = f"blueforge drill {store.run_id}"
    canary = sg("blueforge-canary", "sg-can", tags={"Project": "blueforge", "Purpose": "detection-drill"})
    ec2, sqs, ct, logs = sess.stub("ec2"), sess.stub("sqs"), sess.stub("cloudtrail"), sess.stub("logs")
    ec2.add_response("describe_security_groups", {"SecurityGroups": [canary]})
    ec2.add_response("describe_security_groups", {"SecurityGroups": []})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
    sqs.add_response("receive_message", {})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
    ec2.add_response("describe_security_groups", {"SecurityGroups": [canary]})
    ec2.add_response("authorize_security_group_ingress", {"Return": True})

    def event(eid, group="sg-can", error=None):
        detail = {"eventID": eid, "eventName": "AuthorizeSecurityGroupIngress",
                  "requestParameters": {"groupId": group, "description": marker}}  # fmt: skip
        if error:
            detail["errorCode"] = error
        return _json.dumps({"detail": detail})

    ct.add_response("lookup_events", {"Events": [{
        "EventId": "e-ok", "EventTime": 1764720000,
        "CloudTrailEvent": _json.dumps({"eventID": "e-ok", "requestParameters": {"groupId": "sg-can"},
                                        "userIdentity": {"arn": VERIFIER}, "note": marker}),
    }]})  # fmt: skip
    logs.add_response("filter_log_events", {"events": [{"message": event("e-ok"), "ingestionTime": 1}]})
    sns = lambda e: _json.dumps({"Type": "Notification", "Message": e})  # noqa: E731
    sqs.add_response("receive_message", {"Messages": [
        {"MessageId": "1", "ReceiptHandle": "rh-other", "Body": sns(event("e-x", group="sg-other")),
         "Attributes": {"SentTimestamp": "1"}},
        {"MessageId": "2", "ReceiptHandle": "rh-failed",
         "Body": sns(event("e-dup", error="InvalidPermission.Duplicate")), "Attributes": {"SentTimestamp": "1"}},
        {"MessageId": "3", "ReceiptHandle": "rh-drill", "Body": sns(event("e-ok")),
         "Attributes": {"SentTimestamp": "1"}},
    ]})  # fmt: skip
    sqs.add_response("delete_message", {}, {"QueueUrl": queue, "ReceiptHandle": "rh-drill"})
    ec2.add_response(
        "describe_security_group_rules",
        {
            "SecurityGroupRules": [
                {"SecurityGroupRuleId": "sgr-drill", "GroupId": "sg-can", "IsEgress": False, "Description": marker}
            ]
        },
    )
    ec2.add_response("revoke_security_group_ingress", {"Return": True},
                     {"GroupId": "sg-can", "SecurityGroupRuleIds": ["sgr-drill"]})  # fmt: skip
    ec2.add_response("describe_security_groups", {"SecurityGroups": [canary]})
    out = CheckOutcome()
    drill_cloud_change(ctx, store, Timeline(), out)
    sqs.assert_no_pending_responses()  # exactly one delete, for rh-drill
    ec2.assert_no_pending_responses()
    failed = [o.name for o in out.observations if not o.ok]
    assert failed == [] and any(o.name == "all stages carry the same CloudTrail event" for o in out.observations)


def test_cloud_drill_reads_the_event_id_from_raw_and_sns_wrapped_events():
    import json as _json

    from blueforge.aws_drills import _event_id

    raw = _json.dumps({"detail": {"eventID": "e-1", "eventName": "AuthorizeSecurityGroupIngress"}})
    assert _event_id(raw) == "e-1"
    assert _event_id(_json.dumps({"Type": "Notification", "Message": raw})) == "e-1"
    assert _event_id("not json") is None


def test_public_addresses_are_redacted_in_aws_evidence(tmp_path):
    from blueforge.context import load_environment

    envdir = tmp_path / "environments"
    envdir.mkdir()
    envdir.joinpath("aws.yaml").write_text(f"kind: aws\naws:\n  account_id: '{ACCOUNT}'\n")
    ctx = load_environment("aws", tmp_path)
    text = ctx.redactor.redact(
        '{"PublicIpAddress": "54.169.10.20", "src": "8.8.8.8", "priv": "10.42.1.5", "doc": "192.0.2.0/32"}'
    )
    assert "54.169.10.20" not in text and "8.8.8.8" not in text
    assert "10.42.1.5" in text and "192.0.2.0/32" in text
    text = ctx.redactor.redact("came from 54.169.10.20. Then 2406:da18:abcd::1 and fe80::1 at 12:30:45")
    assert "54.169.10.20" not in text and "2406:da18" not in text
    assert "fe80::1" in text and "12:30:45" in text
    text = ctx.redactor.redact("to 2600:1900:4000:1:2:3:4:: and 2600:1900:4000:1:2:3:4:5 done")
    assert "2600:1900" not in text
    # mixed notation: neither the IPv6 prefix nor the IPv4 tail survives
    text = ctx.redactor.redact("from 2a05:d018:1:2:3:4:5.6.7.8 and 2600:1f18:4c1::203.0.113.10, local ::ffff:10.0.0.1")
    assert "2a05:d018" not in text and "2600:1f18" not in text and "203.0.113.10" not in text
    assert "::ffff:10.0.0.1" in text
    text = ctx.redactor.redact("the request came from 2600:1f18:4c1::54.169.10.20.")
    assert "54.169.10.20" not in text and "2600:1f18" not in text
    # session names in AWS error text, not only in recorded identities
    err = f"User: arn:aws:sts::{ACCOUNT}:assumed-role/BlueForgeVerifier/someone@example.com is not authorized"
    text = ctx.redactor.redact(err)
    assert "someone" not in text and "assumed-role/BlueForgeVerifier/<session>" in text
    text = ctx.redactor.redact(f"denied for arn:aws:sts::{ACCOUNT}:assumed-role/R/someone.")
    assert text.endswith("/<session>.")


def test_caller_identity_evidence_drops_the_session_name(aws):
    _, sess, store = aws
    sso = f"arn:aws:sts::{ACCOUNT}:assumed-role/AWSReservedSSO_BlueForgeDeployer_0123/someone@example.com"
    sess.stub("sts").add_response("get_caller_identity", {"Arn": sso, "Account": ACCOUNT, "UserId": "AROAX:someone"})
    r = run(aws, "aws_identity", {})
    files = list(store.root.rglob("caller-identity.json"))
    text = json.dumps(r.observations) + "".join(f.read_text() for f in files)
    assert files and "someone" not in text and "<session>" in text


def test_ssm_docker_command_times_out_and_is_cancelled(aws, monkeypatch):
    """A command whose invocation never appears may not hang the run: it is
    cancelled on the host and reported as a timeout."""
    import subprocess
    import time as real_time

    CMD_ID = "11111111-2222-3333-4444-555555555555"
    ctx, sess, _ = aws
    ctx.env["docker"] = {"via": "ssm", "instance_id": "i-0abc", "output_bucket": "blueforge-transfer"}
    ssm = sess.stub("ssm")
    sess.stub("s3")
    ssm.add_response("send_command", {"Command": {"CommandId": CMD_ID}})
    ssm.add_client_error("get_command_invocation", service_error_code="InvocationDoesNotExist")
    ssm.add_response("cancel_command", {}, {"CommandId": CMD_ID, "InstanceIds": ["i-0abc"]})
    clock = iter(range(0, 10_000, 30))  # start, one poll, then past the 40 s deadline
    monkeypatch.setattr(real_time, "time", lambda: next(clock))
    monkeypatch.setattr(real_time, "sleep", lambda s: None)
    with pytest.raises(subprocess.TimeoutExpired):
        ctx.run(["docker", "ps"], timeout=10)
    ssm.assert_no_pending_responses()
