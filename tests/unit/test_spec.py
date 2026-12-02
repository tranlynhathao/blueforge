from pathlib import Path

import pytest
import yaml

from blueforge.checks import REGISTRY
from blueforge.runner import load_all
from blueforge.spec import SpecError, load_controls

REPO = Path(__file__).resolve().parents[2]


def write(tmp_path: Path, controls: list) -> Path:
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump({"controls": controls}))
    return p


def base(**over):
    c = {
        "id": "NET-900",
        "title": "t",
        "family": "network_exposure",
        "severity": "high",
        "environments": ["local"],
        "rationale": "r",
        "check": {"type": "docker_published_ports", "params": {"allowed": {"edge": [443]}}},
    }
    c.update(over)
    return c


def test_repository_controls_are_valid():
    controls = load_all(REPO)
    assert len({c.id for c in controls}) == len(controls)
    families = {c.family for c in controls}
    for required in (
        "network_exposure",
        "container_privileges",
        "tls",
        "secrets",
        "logging",
        "waf",
        "detection",
        "vulnerability",
        "drift",
    ):
        assert required in families


@pytest.mark.parametrize(
    "mutation, message",
    [
        ({"check": {"type": "shell", "params": {"cmd": "rm -rf /"}}}, "unknown check type"),
        ({"check": {"type": "docker_published_ports", "params": {"allowed": {}, "cmd": "id"}}}, "unknown parameter"),
        ({"check": {"type": "docker_published_ports", "params": {}}}, "missing required parameter"),
        ({"check": {"type": "docker_published_ports", "params": {"allowed": "edge"}}}, "must be dict"),
        ({"check": {"type": "docker_published_ports", "params": {"allowed": {"edge;id": [1]}}}}, "invalid service"),
        ({"id": "net-1"}, "id must match"),
        ({"family": "magic"}, "family must be"),
        ({"environments": ["prod"]}, "environments must be"),
        ({"exception": "because"}, "EXC-nnn"),
        ({"run": "id"}, "unknown key"),
    ],
)
def test_invalid_controls_are_rejected(tmp_path, mutation, message):
    with pytest.raises(SpecError, match=message):
        load_controls([write(tmp_path, [base(**mutation)])], REGISTRY)


def test_duplicate_ids_rejected(tmp_path):
    with pytest.raises(SpecError, match="duplicate"):
        load_controls([write(tmp_path, [base(), base()])], REGISTRY)


def test_reachability_requires_positive_control(tmp_path):
    c = base(
        check={
            "type": "container_reachability",
            "params": {"probes": [{"network": "app_net", "target": "db", "port": 5432, "expect": "unreachable"}]},
        }
    )
    with pytest.raises(SpecError, match="positive control"):
        load_controls([write(tmp_path, [c])], REGISTRY)


@pytest.mark.parametrize("target", ["db; nc -e /bin/sh x 1", "$(id)", "a b"])
def test_reachability_rejects_injected_targets(tmp_path, target):
    c = base(
        check={
            "type": "container_reachability",
            "params": {
                "probes": [
                    {"network": "app_net", "target": "api", "port": 8080, "expect": "reachable"},
                    {"network": "app_net", "target": target, "port": 5432, "expect": "unreachable"},
                ]
            },
        }
    )
    with pytest.raises(SpecError, match="invalid target"):
        load_controls([write(tmp_path, [c])], REGISTRY)


def test_db_identifiers_must_be_plain(tmp_path):
    c = base(
        family="iam",
        check={
            "type": "db_least_privilege",
            "params": {"service": "db", "app_role": "bf_app'; DROP TABLE x;--", "database": "d", "admin_role": "a"},
        },
    )
    with pytest.raises(SpecError, match="plain SQL identifier"):
        load_controls([write(tmp_path, [c])], REGISTRY)


def test_corpus_path_cannot_escape_repo(tmp_path):
    c = base(family="waf", check={"type": "waf_corpus", "params": {"corpus": "../../etc/passwd"}})
    with pytest.raises(SpecError, match="corpus path"):
        load_controls([write(tmp_path, [c])], REGISTRY)
