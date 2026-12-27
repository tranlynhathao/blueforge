"""The committed PayProof profile: its rules against its recorded events."""

from __future__ import annotations

from pathlib import Path

import yaml

from blueforge.exercise import load_exercises, replay_recordings, rules_of

PAYPROOF = Path(__file__).resolve().parents[2] / "profiles" / "payproof"


def test_the_payproof_rules_behave_as_recorded():
    env = yaml.safe_load((PAYPROOF / "environment.yaml").read_text())
    results = replay_recordings(PAYPROOF, env)
    assert len(results) == 7
    assert {r["rule"]: r["status"] for r in results} == {r["rule"]: "PASS" for r in results}
    for r in results:
        names = [c["file"] for c in r["cases"]]
        assert "fires-at-threshold.jsonl" in names and any(
            n.startswith("silent-") and "ordinary" not in n for n in names
        )


def test_every_payproof_rule_has_an_exercise_that_expects_it():
    rules = rules_of(PAYPROOF)
    exercises = load_exercises(PAYPROOF, rules)
    assert {r for e in exercises for r in e.expect_fire} == set(rules)
    assert any(not e.expect_fire for e in exercises), "ordinary traffic must be one of the exercises"
