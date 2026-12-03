from pathlib import Path

import pytest

from blueforge.checks.container import evaluate_hardening
from blueforge.checks.network import parse_nmap_ports
from blueforge.checks.supply_chain import summarize_trivy
from blueforge.checks.tls import parse_ssl_enum
from blueforge.checks.waf import load_corpus
from blueforge.detect import Rule, evaluate, load_rules
from blueforge.model import CheckOutcome
from blueforge.redact import Redactor
from blueforge.spec import SpecError
from blueforge.waflog import audit_records

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "tests" / "fixtures"


# --- redaction ---------------------------------------------------------------


@pytest.mark.parametrize(
    "text, label",
    [
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def", "authorization_header"),
        ("curl -H 'bearer abcdefghij1234567890'", "bearer_token"),
        ("key AKIAIOSFODNN7EXAMPLE used", "aws_access_key_id"),
        ("password=hunter2hunter2", "password_assignment"),
        ("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----", "private_key"),
        # STS/boto3 JSON spelling of temporary credentials
        ('{"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}', "aws_secret_access_key"),
        ('{"SessionToken": "' + "IQoJb3JpZ2luX2VjE" + "A" * 120 + '"}', "aws_session_token"),
        ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws_secret_access_key"),
        # JSON encoded inside a log message string, and single-quoted (Python repr)
        ('{"msg": "{\\"SecretAccessKey\\": \\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\\"}"}',
         "aws_secret_access_key"),
        ("{'SecretAccessKey': 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'}", "aws_secret_access_key"),
        ("{'SessionToken': '" + "IQoJb3JpZ2luX2VjE" + "A" * 120 + "'}", "aws_session_token"),
    ],
)  # fmt: skip
def test_redactor_patterns(text, label):
    r = Redactor()
    assert label in r.contains_secret(text)
    out = r.redact(text)
    assert f"[REDACTED:{label}]" in out or "[REDACTED:" in out
    assert not r.contains_secret(out)


def test_redactor_covers_prefixed_names_and_the_whole_value():
    r = Redactor()
    key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    escaped = key.replace("/", "\\/")  # JSON may escape the slash
    for text in (
        f"TF_VAR_aws_secret_access_key={key}",
        f'"SecretAccessKey": "{key}extra+tail=="',
        f'{{"SecretAccessKey": "{escaped}"}}',
    ):
        out = r.redact(text)
        assert "wJalr" not in out and "tail" not in out and "EXAMPLEKEY" not in out and not r.contains_secret(out)


def test_redactor_known_values_take_priority():
    r = Redactor([("token_alice", "plain-looking-value-123")])
    assert r.redact("x plain-looking-value-123 y") == "x [REDACTED:token_alice] y"
    assert r.contains_secret("plain-looking-value-123") == ["token_alice"]
    assert r.contains_secret("nothing here") == []


def test_redactor_normalizes_local_paths():
    r = Redactor()
    r.add_path("/Users/someone", "~")
    r.add_path("/Users/someone/work/blueforge", "<repo>")
    assert r.redact("/Users/someone/work/blueforge/runs/x and /Users/someone/.aws") == "<repo>/runs/x and ~/.aws"


# --- detection engine ----------------------------------------------------------

RULE = Rule("DET-APP-001", "t", "api", {"event_type": "authz.denied"}, "actor", 3, 60, "medium", "", None)


def ev(t: int, actor: str, et: str = "authz.denied") -> dict:
    return {"ts": f"2026-12-02T10:00:{t:02d}Z", "event_type": et, "actor": actor, "request_id": f"r{t}{actor}"}


def test_threshold_fires_once_per_window():
    events = [ev(i, "usr_m") for i in range(0, 10)]
    alerts = evaluate(RULE, events)
    assert len(alerts) == 1 and alerts[0]["actor"] == "usr_m" and alerts[0]["count"] == 3


def test_threshold_respects_window_grouping_and_match():
    spread = [{**ev(0, "usr_m"), "ts": f"2026-12-02T10:0{i}:00Z"} for i in range(4)]  # one per minute
    assert evaluate(RULE, spread) == []
    mixed = [ev(1, "usr_a"), ev(2, "usr_b"), ev(3, "usr_c")]
    assert evaluate(RULE, mixed) == []
    other_type = [ev(i, "usr_m", "authz.allowed") for i in range(5)]
    assert evaluate(RULE, other_type) == []
    no_actor = [{**ev(i, ""), "actor": ""} for i in range(5)]
    assert evaluate(RULE, no_actor) == []


def test_repository_rules_load():
    rules = load_rules(REPO / "detections")
    assert {"DET-APP-001", "DET-WAF-001"} <= set(rules)
    assert rules["DET-APP-001"].cloudwatch_filter


# --- parsers over real tool output --------------------------------------------


def test_parse_nmap_ports_fixture():
    ports = parse_nmap_ports((FIX / "nmap-ports.xml").read_text())
    assert ports == {5432: "closed", 8080: "open", 8443: "open"}


def test_parse_ssl_enum_fixture():
    parsed = parse_ssl_enum((FIX / "nmap-ssl-enum-ciphers.xml").read_text())
    assert set(parsed["protocols"]) == {"TLSv1.2", "TLSv1.3"}
    assert parsed["least_strength"] == "A"


def test_xml_parser_rejects_entities():
    evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><nmaprun>&e;</nmaprun>'
    with pytest.raises(Exception):  # noqa: B017 - defusedxml raises its own exception types
        parse_nmap_ports(evil)


def test_audit_records_extracts_rule_ids():
    line = (
        '{"transaction":{"unique_id":"abc","is_interrupted":true,"request":{"uri":"/x","method":"GET"},'
        '"response":{"http_code":403},"messages":[{"message":"SQLi","details":{"ruleId":"942100",'
        '"data":"Matched","severity":"2","tags":["attack-sqli","OWASP_CRS"]}}]}}'
    )
    rec = audit_records("noise\n" + line + "\n")["abc"]
    assert rec["rules"][0]["rule_id"] == "942100" and rec["rules"][0]["tags"] == ["attack-sqli"]


# --- container hardening ---------------------------------------------------------


def inspect_doc(**hc):
    base = {
        "Privileged": False,
        "CapAdd": None,
        "CapDrop": ["ALL"],
        "SecurityOpt": ["no-new-privileges:true"],
        "ReadonlyRootfs": True,
        "NetworkMode": "bridge",
        "PidMode": "",
        "IpcMode": "private",
        "UTSMode": "",
        "Memory": 1,
        "PidsLimit": 1,
    }
    base.update(hc)
    return {"Config": {"User": "65532:65532"}, "HostConfig": base, "Mounts": []}


def failed(doc, exempt=frozenset()):
    out = CheckOutcome()
    evaluate_hardening("svc", doc, set(exempt), out)
    return [o.name for o in out.observations if not o.ok]


def test_hardened_container_passes():
    assert failed(inspect_doc()) == []


@pytest.mark.parametrize(
    "change, expected",
    [
        ({"Privileged": True}, "not privileged"),
        ({"CapAdd": ["NET_ADMIN"]}, "adds no capabilities"),
        ({"CapDrop": None}, "drops all capabilities"),
        ({"SecurityOpt": []}, "no-new-privileges"),
        ({"ReadonlyRootfs": False}, "read-only root filesystem"),
        ({"PidMode": "host"}, "PidMode not host"),
        ({"Memory": 0}, "memory limit"),
    ],
)
def test_each_weakening_is_detected(change, expected):
    assert any(expected in name for name in failed(inspect_doc(**change)))


def test_root_user_and_docker_socket_detected():
    doc = inspect_doc()
    doc["Config"]["User"] = ""
    doc["Mounts"] = [{"Type": "bind", "Source": "/var/run/docker.sock"}]
    names = failed(doc)
    assert any("non-root" in n for n in names) and any("sensitive host mounts" in n for n in names)


def test_read_only_exemption_is_explicit():
    assert failed(inspect_doc(ReadonlyRootfs=False), exempt={"svc"}) == []


# --- trivy and corpus ------------------------------------------------------------


def test_trivy_summary_marks_fixable_and_exceptions():
    report = {
        "Results": [
            {
                "Target": "img",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "PkgName": "a", "Severity": "HIGH", "FixedVersion": "2"},
                    {"VulnerabilityID": "CVE-2", "PkgName": "b", "Severity": "HIGH", "FixedVersion": ""},
                    {"VulnerabilityID": "CVE-3", "PkgName": "c", "Severity": "LOW", "FixedVersion": "1"},
                ],
            }
        ]
    }
    s = summarize_trivy(report, {"CVE-1": {}})
    assert s["counts"]["HIGH"] == 2
    by = {v["id"]: v for v in s["vulnerabilities"]}
    assert by["CVE-1"]["excepted"] and by["CVE-2"]["fixed"] is None


def test_repository_corpus_is_well_formed():
    c = load_corpus(REPO / "edge/waf/corpus/payments.yaml")
    assert len(c["legitimate"]) >= 10 and len(c["attacks"]) >= 8
    assert all(a.get("expect_rules") for a in c["attacks"])


def test_corpus_rejects_unknown_keys(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("legitimate: [{name: a, method: GET, path: /, exec: id}]\nattacks: []\n")
    with pytest.raises(SpecError):
        load_corpus(p)
