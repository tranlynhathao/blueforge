"""scripts/gen-local-secrets.sh: what a second run keeps and what it renews."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/gen-local-secrets.sh"
KEPT = ["db_admin_password", "db_app_password", "token_alice", "api_tokens"]

pytestmark = pytest.mark.skipif(not (shutil.which("bash") and shutil.which("openssl")), reason="needs bash and openssl")


@pytest.fixture
def lab(tmp_path):
    (tmp_path / "scripts").mkdir()
    shutil.copy(SCRIPT, tmp_path / "scripts" / SCRIPT.name)
    generate(tmp_path)
    return tmp_path


def generate(lab: Path, *args: str) -> str:
    done = subprocess.run(
        ["bash", str(lab / "scripts" / SCRIPT.name), *args], capture_output=True, text=True, check=True
    )
    return done.stdout


def secrets(lab: Path) -> dict[str, bytes]:
    return {name: (lab / ".secrets" / name).read_bytes() for name in [*KEPT, "tls.crt", "tls.key"]}


def valid_for(lab: Path, days: int) -> bool:
    crt = str(lab / ".secrets/tls.crt")
    return subprocess.run(["openssl", "x509", "-checkend", str(days * 86400), "-noout", "-in", crt]).returncode == 0


def issue(lab: Path, days: int) -> None:
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
        + ["-days", str(days), "-subj", "/CN=blueforge.local"]
        + ["-keyout", str(lab / ".secrets/tls.key"), "-out", str(lab / ".secrets/tls.crt")],
        check=True,
        capture_output=True,
    )


def test_a_second_run_changes_nothing_while_the_certificate_is_current(lab):
    before = secrets(lab)
    assert valid_for(lab, 25)
    assert "renewing" not in generate(lab)
    assert secrets(lab) == before


def test_a_certificate_close_to_expiry_is_renewed_and_the_other_secrets_are_kept(lab):
    issue(lab, days=5)
    before = secrets(lab)
    assert not valid_for(lab, 7)
    assert "renewing" in generate(lab)
    after = secrets(lab)
    assert valid_for(lab, 25)
    assert after["tls.crt"] != before["tls.crt"]
    assert {name: after[name] for name in KEPT} == {name: before[name] for name in KEPT}


def test_a_certificate_with_more_than_the_margin_left_is_kept(lab):
    issue(lab, days=12)
    before = secrets(lab)
    generate(lab)
    assert secrets(lab) == before


def test_force_replaces_everything(lab):
    before = secrets(lab)
    generate(lab, "--force")
    after = secrets(lab)
    assert all(after[name] != before[name] for name in before)
