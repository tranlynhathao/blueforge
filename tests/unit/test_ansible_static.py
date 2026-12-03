"""Static checks of the Ansible deploy playbook (no host is contacted)."""

from pathlib import Path

import yaml

PLAY = yaml.safe_load((Path(__file__).parents[2] / "configuration/ansible/deploy.yml").read_text())[0]


def test_deploy_checks_the_target_before_any_secret_is_copied():
    # the inventory label alone must not decide where the TLS key and
    # database passwords go: connection and reported vendor are asserted
    checks = [t for t in PLAY["pre_tasks"] if "ansible.builtin.assert" in t]
    that = " ".join(c for t in checks for c in t["ansible.builtin.assert"]["that"])
    assert "ansible_connection in" in that and "ansible_system_vendor == 'Amazon EC2'" in that
    assert any(t.get("ansible.builtin.setup") for t in PLAY["pre_tasks"])


def test_staged_tarballs_are_removed_even_when_a_step_fails():
    blocks = [t for t in PLAY["tasks"] if "block" in t]
    assert len(blocks) == 1
    names = [t["name"] for t in blocks[0]["block"]]
    assert "Image tarballs" in names and "Start the stack" in names
    cleanup = blocks[0]["always"][0]
    assert cleanup["ansible.builtin.file"] == {"path": "/var/tmp/blueforge", "state": "absent"}
