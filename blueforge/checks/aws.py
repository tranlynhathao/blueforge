"""AWS checks for the deployed lab (environment kind "aws").

Each check says how its verdict was reached, because the strength of the
evidence differs:

  observed   - read from the live account (Describe*/Get* calls)
  executed   - an action was attempted and AWS answered (EC2 DryRun calls,
               a real HTTPS request followed through CloudWatch Logs)
  simulated  - IAM policy simulation: AWS evaluates the policies, nothing is
               attempted

The unit tests drive these checks with stubbed AWS responses. Those tests
prove the decision logic only; a PASS here means something only when the run
was made against the real account (run.json records the environment).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from ..model import CheckOutcome, CheckPrerequisiteMissing
from ..spec import ParamSpec, SpecError
from . import Check, register

if TYPE_CHECKING:
    from ..context import RunContext

ACCOUNT = re.compile(r"^\d{12}$")
ROLE_NAME = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")
ACTION = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9*]+$")


# --------------------------------------------------------------------- session


def aws_cfg(ctx: RunContext) -> dict[str, Any]:
    cfg = ctx.env.get("aws") or {}
    if not ACCOUNT.match(str(cfg.get("account_id", ""))):
        raise CheckPrerequisiteMissing("environment has no aws.account_id")
    return cfg


def session(ctx: RunContext):
    """boto3 session for the environment. Credentials come from the named
    profile (operator) or the standard environment variables (CI with OIDC);
    they are never read or written by BlueForge itself."""
    try:
        import boto3
    except ImportError as e:  # pragma: no cover - depends on the install
        raise CheckPrerequisiteMissing("boto3 not installed (uv sync --extra aws)") from e
    cached = getattr(ctx, "_aws_session", None)
    if cached is not None:
        return cached
    cfg = aws_cfg(ctx)
    s = boto3.Session(profile_name=cfg.get("profile") or None, region_name=cfg.get("region", "ap-southeast-1"))
    ident = s.client("sts").get_caller_identity()
    if ident["Account"] != str(cfg["account_id"]):
        raise RuntimeError("credentials belong to a different AWS account than the environment; refusing to continue")
    ctx._aws_session = s  # type: ignore[attr-defined]
    ctx._aws_identity = ident  # type: ignore[attr-defined]
    return s


def client(ctx: RunContext, name: str):
    return session(ctx).client(name)


def identity(ctx: RunContext) -> dict[str, Any]:
    session(ctx)
    return ctx._aws_identity  # type: ignore[attr-defined]


def caller_role(arn: str) -> str | None:
    m = re.match(r"^arn:aws[a-z-]*:sts::\d{12}:assumed-role/([^/]+)/", arn)
    return m.group(1) if m else None


def lab_groups(ctx: RunContext) -> dict[str, dict[str, Any]]:
    ec2 = client(ctx, "ec2")
    groups = ec2.describe_security_groups(Filters=[{"Name": "tag:Project", "Values": ["blueforge"]}])["SecurityGroups"]
    by_name = {g["GroupName"]: g for g in groups}
    vpc_ids = {g["VpcId"] for g in groups}
    if vpc_ids:
        default = ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": sorted(vpc_ids)}, {"Name": "group-name", "Values": ["default"]}]
        )["SecurityGroups"]
        for g in default:
            by_name["default"] = g
    return by_name


def _rules(group: dict[str, Any], key: str) -> list[dict[str, Any]]:
    out = []
    for p in group.get(key, []):
        base = {"proto": p.get("IpProtocol"), "from": p.get("FromPort"), "to": p.get("ToPort")}
        for r in p.get("IpRanges", []):
            out.append({**base, "cidr": r.get("CidrIp")})
        for r in p.get("Ipv6Ranges", []):
            out.append({**base, "cidr": r.get("CidrIpv6")})
        for r in p.get("UserIdGroupPairs", []):
            out.append({**base, "group": r.get("GroupId")})
        for r in p.get("PrefixListIds", []):
            out.append({**base, "prefix_list": r.get("PrefixListId")})
    return out


# ---------------------------------------------------------------------- checks


@register
class AwsIdentity(Check):
    """IAM-201: the runner uses temporary credentials in the lab account, and
    never root or a long-lived IAM user. (observed)"""

    type = "aws_identity"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(optional={"expect_role": str})

    def validate_values(self, where, params):
        if "expect_role" in params:
            from . import require_match

            require_match(where, ROLE_NAME, params["expect_role"], "role name")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        ident = identity(ctx)
        arn = ident["Arn"]
        role = caller_role(arn)
        # The session name of an assumed role is the signed-in user (for IAM
        # Identity Center often an e-mail address): never recorded.
        shown = re.sub(r"^(arn:[^:]+:sts::[^:]*:assumed-role/[^/]+)/.+$", r"\1/<session>", arn)
        out.observe("caller is not the root user", not arn.endswith(":root"), "not root", shown.rsplit(":", 1)[-1])
        out.observe("credentials are temporary (assumed role)", role is not None, "assumed-role", shown.split(":")[5])
        if "expect_role" in control.params:
            out.observe(
                "caller is the expected role",
                role == control.params["expect_role"],
                control.params["expect_role"],
                role,
            )
        out.evidence.append(
            store.write(control.id, "caller-identity.json", {"Arn": shown, "Account": ident["Account"]})
        )
        return out


@register
class AwsSecurityGroups(Check):
    """NET-101: the edge group admits only HTTPS from approved ranges; the
    canary and default groups admit nothing and the canary is attached to
    nothing. (observed)"""

    type = "aws_security_groups"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(
        required={"edge_group": str, "canary_group": str, "https_port": int}, optional={"egress_tcp_ports": list}
    )

    def run(self, ctx, control, store):
        out = CheckOutcome()
        cfg = aws_cfg(ctx)
        approved = {str(ipaddress.ip_network(c)) for c in cfg.get("allowed_https_cidrs", [])}
        if not approved:
            raise CheckPrerequisiteMissing("aws.allowed_https_cidrs not configured")
        groups = lab_groups(ctx)
        snapshot = {}
        for key in ("edge_group", "canary_group"):
            name = control.params[key]
            out.observe(f"{name} exists", name in groups, "present", "present" if name in groups else "missing")
        edge = groups.get(control.params["edge_group"])
        if edge:
            ingress = _rules(edge, "IpPermissions")
            snapshot["edge_ingress"] = ingress
            port = control.params["https_port"]
            bad = [
                r
                for r in ingress
                if not (r["proto"] == "tcp" and r["from"] == port and r["to"] == port and r.get("cidr") in approved)
            ]
            out.observe(
                "edge ingress: only TCP 443 from approved CIDRs",
                not bad and bool(ingress),
                f"tcp/{port} from approved",
                bad or "ok",
            )
            world = [r for r in ingress if r.get("cidr") in ("0.0.0.0/0", "::/0")]
            out.observe("edge ingress: nothing open to the whole Internet", not world, [], world)
            egress = _rules(edge, "IpPermissionsEgress")
            snapshot["edge_egress"] = egress
            if "egress_tcp_ports" in control.params:
                # EXC-002: destinations are open, so the ports are the boundary.
                ports = set(control.params["egress_tcp_ports"])
                extra = [r for r in egress if not (r["proto"] == "tcp" and r["from"] == r["to"] and r["from"] in ports)]
                out.observe(
                    f"edge egress: only TCP {sorted(ports)} (EXC-002 scope)",
                    not extra,
                    [f"tcp/{x}" for x in sorted(ports)],
                    extra or "ok",
                )
        canary = groups.get(control.params["canary_group"])
        if canary:
            rules = _rules(canary, "IpPermissions")
            out.observe("canary has no ingress rules", not rules, [], rules)
            enis = client(ctx, "ec2").describe_network_interfaces(
                Filters=[{"Name": "group-id", "Values": [canary["GroupId"]]}]
            )
            attached = [e["NetworkInterfaceId"] for e in enis["NetworkInterfaces"]]
            out.observe("canary is attached to no network interface", not attached, [], attached)
            snapshot["canary_ingress"] = rules
        default = groups.get("default")
        out.observe(
            "VPC default group has no rules",
            bool(default) and not _rules(default, "IpPermissions") and not _rules(default, "IpPermissionsEgress"),
            "no rules",
            _rules(default, "IpPermissions") + _rules(default, "IpPermissionsEgress") if default else "missing",
        )
        out.evidence.append(store.write(control.id, "security-groups.json", snapshot))
        return out


@register
class AwsInstanceConfig(Check):
    """HST-101: the workload instance is x86-64, requires IMDSv2, has no key
    pair, encrypted volumes and only the edge group. (observed)"""

    type = "aws_instance_config"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(required={"name_tag": str, "edge_group": str})

    def run(self, ctx, control, store):
        out = CheckOutcome()
        ec2 = client(ctx, "ec2")
        res = ec2.describe_instances(
            Filters=[
                {"Name": "tag:Name", "Values": [control.params["name_tag"]]},
                {"Name": "instance-state-name", "Values": ["running"]},
            ]
        )
        insts = [i for r in res["Reservations"] for i in r["Instances"]]
        out.observe("exactly one running workload instance", len(insts) == 1, 1, len(insts))
        if len(insts) != 1:
            out.evidence.append(store.write(control.id, "instances.json", [i.get("InstanceId") for i in insts]))
            return out
        i = insts[0]
        md = i.get("MetadataOptions", {})
        out.observe("architecture is x86_64", i.get("Architecture") == "x86_64", "x86_64", i.get("Architecture"))
        out.observe("IMDSv2 required", md.get("HttpTokens") == "required", "required", md.get("HttpTokens"))
        out.observe("IMDS hop limit 1", md.get("HttpPutResponseHopLimit") == 1, 1, md.get("HttpPutResponseHopLimit"))
        out.observe("no SSH key pair", not i.get("KeyName"), None, i.get("KeyName"))
        sgs = sorted(g["GroupName"] for g in i.get("SecurityGroups", []))
        out.observe(
            "only the edge security group", sgs == [control.params["edge_group"]], [control.params["edge_group"]], sgs
        )
        out.observe(
            "instance profile attached",
            bool(i.get("IamInstanceProfile")),
            "present",
            (i.get("IamInstanceProfile") or {}).get("Arn", "none").rsplit("/", 1)[-1],
        )
        vol_ids = [m["Ebs"]["VolumeId"] for m in i.get("BlockDeviceMappings", []) if "Ebs" in m]
        vols = ec2.describe_volumes(VolumeIds=vol_ids)["Volumes"] if vol_ids else []
        unencrypted = [v["VolumeId"] for v in vols if not v.get("Encrypted")]
        out.observe("all EBS volumes encrypted", bool(vols) and not unencrypted, [], unencrypted)
        out.evidence.append(
            store.write(
                control.id,
                "instance.json",
                {
                    "InstanceId": i["InstanceId"],
                    "InstanceType": i.get("InstanceType"),
                    "Architecture": i.get("Architecture"),
                    "MetadataOptions": md,
                    "KeyName": i.get("KeyName"),
                    "SecurityGroups": sgs,
                    "Volumes": [
                        {"VolumeId": v["VolumeId"], "Encrypted": v.get("Encrypted"), "VolumeType": v.get("VolumeType")}
                        for v in vols
                    ],
                    "PublicIpAddress": i.get("PublicIpAddress"),
                },
            )
        )
        return out


@register
class AwsIamSimulation(Check):
    """IAM-202: policy simulation for a lab role: listed actions must be
    allowed, listed actions must be denied. (simulated: nothing is attempted)"""

    type = "aws_iam_simulation"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(required={"role": str, "allow": list, "deny": list})

    def validate_values(self, where, params):
        from . import require_match

        require_match(where, ROLE_NAME, params["role"], "role name")
        for entry in params["allow"] + params["deny"]:
            if not isinstance(entry, dict) or not ACTION.match(str(entry.get("action", ""))):
                raise SpecError(f"{where}: entries need an action like service:Action")
            if "resource" in entry and not isinstance(entry["resource"], str):
                raise SpecError(f"{where}: resource must be a string")

    def _resource(self, ctx, text: str) -> str:
        cfg = aws_cfg(ctx)
        return text.replace("{account}", str(cfg["account_id"])).replace(
            "{region}", cfg.get("region", "ap-southeast-1")
        )

    def run(self, ctx, control, store):
        out = CheckOutcome()
        cfg = aws_cfg(ctx)
        iam = client(ctx, "iam")
        role_arn = f"arn:aws:iam::{cfg['account_id']}:role/{control.params['role']}"
        rows = []
        for want, entries in (("allowed", control.params["allow"]), ("denied", control.params["deny"])):
            for e in entries:
                resource = self._resource(ctx, e.get("resource", "*"))
                r = iam.simulate_principal_policy(
                    PolicySourceArn=role_arn, ActionNames=[e["action"]], ResourceArns=[resource]
                )
                decision = r["EvaluationResults"][0]["EvalDecision"]
                ok = (decision == "allowed") if want == "allowed" else (decision != "allowed")
                out.observe(
                    f"{control.params['role']}: {e['action']} on {resource.rsplit(':', 1)[-1]} is {want}",
                    ok,
                    want,
                    decision,
                )
                rows.append({"action": e["action"], "resource": resource, "expected": want, "decision": decision})
        out.evidence.append(
            store.write(
                control.id,
                "simulation.json",
                {
                    "role": control.params["role"],
                    "method": "iam:SimulatePrincipalPolicy",
                    "evidence_method": "simulated: IAM policy evaluation; the actions were not called",
                    "results": rows,
                },
            )
        )
        return out


DRY_RUN_ACTIONS = ("authorize_canary_ingress", "run_instances", "create_security_group")


@register
class AwsDryRunDenial(Check):
    """IAM-203: as the verifier role, attempt state-changing EC2 calls with
    DryRun=True. AWS answers UnauthorizedOperation (denied) or DryRunOperation
    (would have been allowed); nothing is changed either way. (executed)"""

    type = "aws_dry_run_denial"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(required={"as_role": str, "actions": list, "canary_group": str})

    def validate_values(self, where, params):
        bad = set(params["actions"]) - set(DRY_RUN_ACTIONS)
        if bad or not params["actions"]:
            raise SpecError(f"{where}: actions must be from {DRY_RUN_ACTIONS}")

    def run(self, ctx, control, store):
        from botocore.exceptions import ClientError

        out = CheckOutcome()
        role = caller_role(identity(ctx)["Arn"])
        if role != control.params["as_role"]:
            raise CheckPrerequisiteMissing(
                f"must run as {control.params['as_role']} (GitHub OIDC); current role: {role}"
            )
        ec2 = client(ctx, "ec2")
        canary = lab_groups(ctx).get(control.params["canary_group"])
        if not canary:
            raise RuntimeError("canary group not found")
        calls = {
            "authorize_canary_ingress": lambda: ec2.authorize_security_group_ingress(
                DryRun=True, GroupId=canary["GroupId"], IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
            ),
            "run_instances": lambda: ec2.run_instances(
                DryRun=True, ImageId="ami-00000000000000000", InstanceType="t3.micro", MinCount=1, MaxCount=1
            ),
            "create_security_group": lambda: ec2.create_security_group(
                DryRun=True, GroupName="bf-dry-run", Description="dry run", VpcId=canary["VpcId"]
            ),
        }
        rows = []
        for name in control.params["actions"]:
            try:
                calls[name]()
                code = "Succeeded"  # DryRun never succeeds; treat as a defect
            except ClientError as e:
                code = e.response["Error"]["Code"]
            out.observe(f"{name} denied for {role}", code == "UnauthorizedOperation", "UnauthorizedOperation", code)
            rows.append({"call": name, "dry_run": True, "response": code})
        out.evidence.append(
            store.write(
                control.id,
                "dry-run.json",
                {
                    "caller_role": role,
                    "evidence_method": "executed: EC2 calls with DryRun=true; AWS authorized or denied, no change",
                    "results": rows,
                },
            )
        )
        return out


@register
class AwsSsmManaged(Check):
    """SSM-001: the workload instance is registered with Systems Manager and
    online, so administration needs no SSH. (observed)"""

    type = "aws_ssm_managed"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(required={"name_tag": str})

    def run(self, ctx, control, store):
        out = CheckOutcome()
        res = client(ctx, "ec2").describe_instances(
            Filters=[
                {"Name": "tag:Name", "Values": [control.params["name_tag"]]},
                {"Name": "instance-state-name", "Values": ["running"]},
            ]
        )
        ids = [i["InstanceId"] for r in res["Reservations"] for i in r["Instances"]]
        if not ids:
            raise RuntimeError("no running workload instance")
        info = client(ctx, "ssm").describe_instance_information(Filters=[{"Key": "InstanceIds", "Values": ids}])[
            "InstanceInformationList"
        ]
        by_id = {i["InstanceId"]: i for i in info}
        for iid in ids:
            i = by_id.get(iid, {})
            out.observe(
                f"{iid} managed by SSM and online",
                i.get("PingStatus") == "Online",
                "Online",
                i.get("PingStatus", "not registered"),
            )
        out.evidence.append(
            store.write(
                control.id,
                "ssm.json",
                [
                    {
                        k: i.get(k)
                        for k in (
                            "InstanceId",
                            "PingStatus",
                            "AgentVersion",
                            "PlatformName",
                            "PlatformVersion",
                            "LastPingDateTime",
                        )
                    }
                    for i in info
                ],
            )
        )
        return out


@register
class AwsCloudTrail(Check):
    """LOG-101: the lab trail is logging, validates log files, is encrypted
    with the lab key and delivered recently. (observed)"""

    type = "aws_cloudtrail"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(required={"trail": str, "max_delivery_age_minutes": int})

    def run(self, ctx, control, store):
        out = CheckOutcome()
        ct = client(ctx, "cloudtrail")
        trails = ct.describe_trails(trailNameList=[control.params["trail"]])["trailList"]
        out.observe("trail exists", len(trails) == 1, 1, len(trails))
        if not trails:
            return out
        t = trails[0]
        status = ct.get_trail_status(Name=t["TrailARN"])
        out.observe("trail is logging", status.get("IsLogging") is True, True, status.get("IsLogging"))
        out.observe(
            "log file validation enabled",
            t.get("LogFileValidationEnabled") is True,
            True,
            t.get("LogFileValidationEnabled"),
        )
        out.observe(
            "encrypted with a KMS key", bool(t.get("KmsKeyId")), "KMS key", "set" if t.get("KmsKeyId") else "none"
        )
        last = status.get("LatestDeliveryTime")
        age = (dt.datetime.now(dt.UTC) - last).total_seconds() / 60 if last else None
        limit = control.params["max_delivery_age_minutes"]
        out.observe(
            "recent delivery to S3",
            age is not None and age <= limit,
            f"<= {limit} min",
            None if age is None else round(age, 1),
        )
        out.observe("no delivery error", not status.get("LatestDeliveryError"), None, status.get("LatestDeliveryError"))
        out.evidence.append(
            store.write(
                control.id,
                "trail.json",
                {
                    "trail": {
                        k: t.get(k)
                        for k in (
                            "Name",
                            "IsMultiRegionTrail",
                            "LogFileValidationEnabled",
                            "IncludeGlobalServiceEvents",
                            "HomeRegion",
                        )
                    },
                    "status": {
                        k: (v.isoformat() if isinstance(v, dt.datetime) else v)
                        for k, v in status.items()
                        if k != "ResponseMetadata"
                    },
                },
            )
        )
        return out


@register
class AwsLogDelivery(Check):
    """LOG-102: a real HTTPS request through the edge appears, by its request
    ID, in the edge and API log groups in CloudWatch Logs. Delivery latency
    is measured from the request to the first poll that finds it. (executed)"""

    type = "aws_log_delivery"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(required={"path": str, "actor": str, "groups": list, "timeout_seconds": int})

    def run(self, ctx, control, store):
        from ..httpclient import EdgeClient

        out = CheckOutcome()
        logs = client(ctx, "logs")
        edge = EdgeClient(ctx)
        resp = edge.request("GET", control.params["path"], actor=control.params["actor"])
        rid = resp.request_id
        out.observe("request served", resp.status == 200 and bool(rid), 200, resp.status)
        start_ms = int(resp.sent_at * 1000) - 5000
        found: dict[str, float] = {}
        deadline = time.time() + control.params["timeout_seconds"]
        while time.time() < deadline and len(found) < len(control.params["groups"]):
            for g in control.params["groups"]:
                if g in found:
                    continue
                ev = logs.filter_log_events(logGroupName=g, startTime=start_ms, filterPattern=f'"{rid}"', limit=5)
                if ev.get("events"):
                    found[g] = round(time.time() - resp.sent_at, 1)
            if len(found) < len(control.params["groups"]):
                time.sleep(5)
        for g in control.params["groups"]:
            out.observe(
                f"request {rid[:8]}… found in {g}",
                g in found,
                "found",
                f"after {found[g]} s" if g in found else "not found",
            )
        out.evidence.append(
            store.write(
                control.id,
                "delivery.json",
                {"request": resp.summary(), "seconds_until_found": found, "poll_interval_seconds": 5},
            )
        )
        return out


@register
class AwsDetectionSync(Check):
    """DET-101: the deployed metric filters, alarms and EventBridge rule match
    the rule files in detections/. (observed)"""

    type = "aws_detection_sync"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(required={"name_prefix": str})

    def run(self, ctx, control, store):
        out = CheckOutcome()
        prefix = control.params["name_prefix"]
        rules = {}
        for f in sorted((ctx.repo_root / "detections").glob("*.yaml")):
            d = yaml.safe_load(f.read_text())
            rules[d["id"]] = d
        cw, ev, logs = client(ctx, "cloudwatch"), client(ctx, "events"), client(ctx, "logs")
        cfg = aws_cfg(ctx)
        # full ARNs in the approved account and region, not name suffixes: a
        # same-named topic or log group elsewhere must not count
        where = f"{cfg.get('region', 'ap-southeast-1')}:{cfg['account_id']}"
        lab_topic = f"arn:aws:sns:{where}:{prefix}-alerts"
        lab_logs = f"arn:aws:logs:{where}:log-group:/{prefix}/events"
        alarms = {a["AlarmName"]: a for a in cw.describe_alarms(AlarmNamePrefix=prefix)["MetricAlarms"]}
        filters = {f["filterName"]: f for f in logs.describe_metric_filters(filterNamePrefix=prefix)["metricFilters"]}
        deployed = {"alarms": {}, "filters": {}, "eventbridge": {}}
        for rid, d in rules.items():
            if d.get("kind") == "threshold" and d.get("cloudwatch"):
                cwd = d["cloudwatch"]
                f = next(
                    (x for x in filters.values() if x["metricTransformations"][0]["metricName"] == cwd["metric_name"]),
                    None,
                )
                out.observe(
                    f"{rid}: metric filter pattern matches source",
                    bool(f) and f["filterPattern"] == cwd["filter_pattern"],
                    cwd["filter_pattern"],
                    f and f["filterPattern"],
                )
                a = alarms.get(f"{prefix}-{rid}")
                out.observe(
                    f"{rid}: alarm threshold and period match source",
                    bool(a) and a["Threshold"] == float(d["threshold"]) and a["Period"] == int(d["window_seconds"]),
                    {"threshold": d["threshold"], "period": d["window_seconds"]},
                    a and {"threshold": a["Threshold"], "period": a["Period"]},
                )
                # OK and INSUFFICIENT_DATA actions notify too (on recovery):
                # they may only be empty or the lab topic
                other = a and [x for k in ("OKActions", "InsufficientDataActions") for x in a.get(k) or []]
                out.observe(
                    f"{rid}: alarm actions enabled and notify only the lab alert topic",
                    bool(a)
                    and a.get("ActionsEnabled") is True
                    and a["AlarmActions"] == [lab_topic]
                    and all(x == lab_topic for x in other),
                    f"ActionsEnabled, actions [...:{prefix}-alerts], OK/insufficient-data actions none or the same",
                    a
                    and {
                        "enabled": a.get("ActionsEnabled"),
                        "actions": [x.split(":")[-1] for x in a["AlarmActions"]],
                        "ok_and_insufficient_data": [x.split(":")[-1] for x in other],
                    },
                )
                deployed["filters"][rid] = f and {"pattern": f["filterPattern"], "group": f["logGroupName"]}
                deployed["alarms"][rid] = a and {
                    "threshold": a["Threshold"],
                    "period": a["Period"],
                    "state": a["StateValue"],
                }
            elif d.get("kind") == "eventbridge":
                name = f"{prefix}-{rid.lower()}"
                try:
                    r = ev.describe_rule(Name=name)
                except Exception as e:  # noqa: BLE001
                    out.observe(f"{rid}: EventBridge rule deployed", False, name, type(e).__name__)
                    continue
                same = json.loads(r["EventPattern"]) == d["eventbridge_pattern"]
                out.observe(
                    f"{rid}: EventBridge pattern matches source", same, "identical", "identical" if same else "differs"
                )
                out.observe(f"{rid}: EventBridge rule enabled", r.get("State") == "ENABLED", "ENABLED", r.get("State"))
                targets = ev.list_targets_by_rule(Rule=name)["Targets"]
                arns = [t["Arn"].removesuffix(":*") for t in targets]
                for svc, want in (("sns", lab_topic), ("logs", lab_logs)):
                    out.observe(
                        f"{rid}: rule targets the lab {svc} destination",
                        want in arns,
                        "..." + want.split(":", 5)[-1],
                        [x.split(":", 5)[-1] for x in arns],
                    )
                out.observe(
                    f"{rid}: rule has no other targets",
                    sorted(arns) == sorted([lab_topic, lab_logs]),
                    2,
                    len(arns),
                )
                # a dead-letter queue receives the full event when delivery fails
                dlq = [t["DeadLetterConfig"]["Arn"] for t in targets if (t.get("DeadLetterConfig") or {}).get("Arn")]
                out.observe(f"{rid}: no dead-letter destination on the targets", not dlq, 0, len(dlq))
                deployed["eventbridge"][rid] = {
                    "state": r.get("State"),
                    "targets": [t["Arn"].split(":")[2] for t in targets],
                }
        out.evidence.append(store.write(control.id, "deployed-detections.json", deployed))
        return out


def evaluate_prowler(
    findings: list[dict[str, Any]], fail_on: list[str], accepted: list[dict[str, str]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Reduce Prowler OCSF results to FAIL rows and the blocking subset.

    Every FAIL at a listed severity blocks, including account-level findings
    (root MFA, password policy) that are not BlueForge resources. Whether a
    finding concerns a BlueForge resource is recorded for triage only."""
    acc = {a["check_id"]: a["reason"] for a in accepted}
    sev = {s.lower() for s in fail_on}
    rows = []
    for f in findings:
        if f.get("status_code") != "FAIL":
            continue
        res_list = f.get("resources") or [{}]
        check_id = (f.get("metadata") or {}).get("event_code") or (f.get("finding_info") or {}).get("uid", "?")
        rows.append(
            {
                "check_id": check_id,
                "severity": str(f.get("severity", "")).lower(),
                "title": (f.get("finding_info") or {}).get("title"),
                "resource": res_list[0].get("uid"),
                "lab_resource": any("blueforge" in json.dumps(r).lower() for r in res_list),
                "accepted_reason": acc.get(check_id),
            }
        )
    return rows, [r for r in rows if r["severity"] in sev and not r["accepted_reason"]]


@register
class ProwlerScan(Check):
    """VUL-101: Prowler (official container image) against the lab account,
    limited to the selected services. Every FAIL result at the listed
    severities fails the control unless accepted with a reason.
    (observed by Prowler)"""

    type = "prowler_scan"
    env_kinds = frozenset({"aws"})
    params = ParamSpec(required={"image": str, "services": list, "fail_on": list}, optional={"accepted": list})

    def validate_values(self, where, params):
        if not re.match(r"^[a-z0-9./-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$", params["image"]):
            raise SpecError(f"{where}: image must be pinned by digest")
        for s in params["services"]:
            if not re.match(r"^[a-z0-9]{2,20}$", s):
                raise SpecError(f"{where}: bad service {s!r}")
        for a in params.get("accepted", []):
            if not isinstance(a, dict) or not {"check_id", "reason"} <= set(a):
                raise SpecError(f"{where}: accepted entries need check_id and reason")

    def run(self, ctx, control, store):
        import tempfile

        out = CheckOutcome()
        cfg = aws_cfg(ctx)
        creds = session(ctx).get_credentials()
        if creds is None:
            raise CheckPrerequisiteMissing("no AWS credentials")
        frozen = creds.get_frozen_credentials()
        env = {
            "AWS_ACCESS_KEY_ID": frozen.access_key,
            "AWS_SECRET_ACCESS_KEY": frozen.secret_key,
            "AWS_SESSION_TOKEN": frozen.token or "",
        }
        for k, v in env.items():
            if v:
                ctx.redactor.add(k.lower(), v)
        with tempfile.TemporaryDirectory(prefix="bf-prowler-") as tmp:
            argv = [
                "docker",
                "run",
                "--rm",
                "--platform",
                "linux/amd64",  # the image is published for amd64 only
                "--read-only",
                "--tmpfs",
                "/tmp",  # noqa: S108 - container-private tmpfs, not a host path
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "-e",
                "AWS_ACCESS_KEY_ID",
                "-e",
                "AWS_SECRET_ACCESS_KEY",
                "-e",
                "AWS_SESSION_TOKEN",
                "-v",
                f"{tmp}:/out",
                control.params["image"],
                "aws",
                "--region",
                cfg.get("region", "ap-southeast-1"),
                "--services",
                *control.params["services"],
                "--output-formats",
                "json-ocsf",
                "--output-directory",
                "/out",
                "--output-filename",
                "prowler",
                "--no-banner",
            ]
            res = ctx.run(argv, timeout=3600, env=env, local=True)
            files = list(Path(tmp).rglob("*.ocsf.json"))
            if not files:
                raise RuntimeError(f"prowler wrote no OCSF output (rc={res.returncode}): {res.stderr[-300:]}")
            findings = json.loads(files[0].read_text())
        rows, blocking = evaluate_prowler(findings, control.params["fail_on"], control.params.get("accepted", []))
        out.observe(
            f"no unaccepted {sorted(control.params['fail_on'])} findings",
            not blocking,
            0,
            [f"{r['check_id']} {r['resource']}" for r in blocking],
        )
        total = len([f for f in findings])
        out.evidence.append(store.write(control.id, "prowler-fail-findings.json", rows))
        on_lab = sum(r["lab_resource"] for r in rows)
        out.summary = f"{total} Prowler results, {len(rows)} FAIL ({on_lab} on lab resources), {len(blocking)} blocking"
        return out


@register
class TerraformDrift(Check):
    """DRF-101: `terraform plan -detailed-exitcode` shows no difference between
    the code and the deployed lab. (observed)"""

    type = "terraform_drift"
    env_kinds = frozenset({"aws"})
    params = ParamSpec()

    def run(self, ctx, control, store):
        out = CheckOutcome()
        cfg = aws_cfg(ctx)
        tf = ctx.repo_root / "infra" / "terraform"
        if not (tf / "terraform.tfstate").is_file():
            raise CheckPrerequisiteMissing("no local Terraform state (run from the operator machine after apply)")
        env = {"AWS_PROFILE": cfg["profile"]} if cfg.get("profile") else {}
        res = ctx.run(
            ["terraform", "plan", "-detailed-exitcode", "-input=false", "-lock=false", "-no-color", "-refresh=true"],
            timeout=900,
            cwd="infra/terraform",
            env=env,
        )
        summary = [line for line in res.stdout.splitlines() if line.startswith(("Plan:", "No changes", "  # "))]
        out.evidence.append(store.write(control.id, "plan-summary.txt", "\n".join(summary)))
        if res.returncode == 1:
            raise RuntimeError(f"terraform plan failed: {res.stderr[-300:]}")
        out.observe(
            "deployed lab matches Terraform", res.returncode == 0, "exit 0 (no changes)", f"exit {res.returncode}"
        )
        return out
