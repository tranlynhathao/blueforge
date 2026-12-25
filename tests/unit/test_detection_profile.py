from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

from blueforge import docker, exercise
from blueforge.cli import main
from blueforge.context import load_profile
from blueforge.detect import Rule, evaluate, load_rules
from blueforge.events import EventSource, load_sources, normalize, read_service
from blueforge.evidence import verify_run
from blueforge.exercise import load_exercises, replay_recordings, rules_of, run_exercises, scan, target_url
from blueforge.model import ExitCode, Status
from blueforge.spec import SpecError

from .test_profile import make_profile

RULE_YAML = {
    "id": "DET-SHOP-001",
    "kind": "threshold",
    "title": "Several foreign orders by one user",
    "source": "audit",
    "match": {"audit.outcome": "DENIED", "audit.reason": ["foreign_order", "not_found"]},
    "group_by": "audit.user_id",
    "distinct": "audit.order_id",
    "threshold": 3,
    "window_seconds": 3600,
}


def line(second: int, user: int | None = 7, order: str | None = "o1", reason: str = "foreign_order", **extra) -> dict:
    return {
        "@timestamp": f"2026-12-25T19:00:{second:02d}+07:00",
        "logger_name": "shop.audit",
        "request_id": f"r{second}",
        "audit.outcome": "DENIED",
        "audit.reason": reason,
        "audit.user_id": user,
        "audit.order_id": order,
        **extra,
    }


SOURCE = EventSource("audit", "app", "@timestamp", {"logger_name": "shop.audit"})


def rule(tmp_path: Path, **change) -> Rule:
    (tmp_path / "r.yaml").write_text(yaml.safe_dump({**RULE_YAML, **change}))
    return load_rules(tmp_path)["DET-SHOP-001"]


def events(*lines: dict) -> list[dict]:
    return normalize(SOURCE, list(lines)).events


# --- engine ------------------------------------------------------------------


def test_distinct_counts_different_objects_not_requests(tmp_path):
    r = rule(tmp_path)
    same = events(*[line(i, order="o1") for i in range(10)])
    assert evaluate(r, same) == []
    three = events(line(1, order="o1"), line(2, order="o2"), line(3, order="o1"), line(4, order="o3"))
    (alert,) = evaluate(r, three)
    assert alert["count"] == 3 and alert["events"] == 4 and alert["audit.user_id"] == "7"
    assert alert["distinct"] == {"field": "audit.order_id", "values": ["o1", "o2", "o3"]}
    assert alert["matched"] == {"audit.reason": ["foreign_order"]}


def test_distinct_ignores_events_without_the_counted_field(tmp_path):
    r = rule(tmp_path)
    assert evaluate(r, events(line(1, order="o1"), line(2, order="o2"), line(3, order=None, reason="not_found"))) == []


def test_distinct_objects_outside_the_window_do_not_add_up(tmp_path):
    r = rule(tmp_path, window_seconds=10)
    assert evaluate(r, events(line(0, order="o1"), line(5, order="o2"), line(30, order="o3"))) == []


def test_a_list_matches_any_of_its_values_and_numbers_match_as_text(tmp_path):
    r = rule(tmp_path, distinct=None, match={"audit.reason": ["foreign_order", "not_found"], "audit.user_id": "7"})
    mixed = events(line(1), line(2, reason="not_found"), line(3, reason="expired"), line(4, user=8), line(5))
    (alert,) = evaluate(r, mixed)
    assert alert["count"] == 3 and alert["matched"] == {"audit.reason": ["foreign_order", "not_found"]}


def test_a_rule_built_with_a_plain_string_is_not_a_substring_match():
    r = Rule("DET-APP-001", "t", "api", {"event_type": "authz.denied"}, "actor", 1, 60, "medium", "", None)
    assert evaluate(r, [{"ts": "2026-12-02T10:00:00Z", "event_type": "authz", "actor": "a"}]) == []


def test_fields_are_read_as_a_whole_key_and_as_a_path(tmp_path):
    r = rule(tmp_path, distinct=None, threshold=1, match={"audit.reason": "foreign_order"})
    nested = {"ts": "2026-12-25T12:00:00Z", "audit": {"reason": "foreign_order", "user_id": 7}}
    assert len(evaluate(r, [nested])) == 1
    assert len(evaluate(r, events(line(1)))) == 1


@pytest.mark.parametrize(
    "change, message",
    [
        ({"window_seconds": 86401}, "window_seconds"),
        ({"distinct": "bad field"}, "distinct"),
        ({"match": {"audit.reason": []}}, "match"),
        ({"match": {"audit.reason": ["ok", 3]}}, "match"),
        ({"match": "audit.reason"}, "match"),
    ],
)
def test_a_rule_that_is_not_well_formed_is_refused(tmp_path, change, message):
    with pytest.raises(SpecError, match=message):
        rule(tmp_path, **change)


def test_a_day_long_window_is_allowed_and_two_rules_cannot_share_an_id(tmp_path):
    assert rule(tmp_path, window_seconds=86400).window_seconds == 86400
    (tmp_path / "s.yaml").write_text(yaml.safe_dump(RULE_YAML))
    with pytest.raises(SpecError, match="duplicate"):
        load_rules(tmp_path)


# --- event sources -------------------------------------------------------------


def test_a_source_keeps_its_own_lines_and_gives_them_a_utc_time():
    other = {**line(1), "logger_name": "org.framework"}
    no_time = {k: v for k, v in line(2).items() if k != "@timestamp"}
    naive = {**line(3), "@timestamp": "2026-12-25T19:00:03"}
    read = normalize(SOURCE, [line(0), other, no_time, naive])
    assert (read.lines, len(read.events), read.dropped) == (4, 1, 3)
    assert read.events[0]["ts"] == "2026-12-25T12:00:00Z" and read.events[0]["@timestamp"].endswith("+07:00")


@pytest.mark.parametrize(
    "sources",
    [
        {"Audit": {"service": "app"}},
        {"audit": {"service": "app; rm"}},
        {"audit": {"service": "app", "where": {"level": 3}}},
        {"audit": "app"},
        ["audit"],
    ],
)
def test_an_event_source_that_is_not_well_formed_is_refused(sources):
    with pytest.raises(SpecError):
        load_sources({"event_sources": sources})


def test_since_is_checked_before_docker_is_asked(tmp_path):
    ctx = load_profile(make_profile(tmp_path))
    with pytest.raises(SpecError, match="since"):
        read_service(ctx, SOURCE, "15m; docker ps")


# --- profile: rules, recordings, exercises ---------------------------------------


def detection_profile(tmp_path: Path, exercises: list[dict] | None = None, **edge) -> Path:
    edge = {"scheme": "http", "server_name": "127.0.0.1", "connect_address": "127.0.0.1", "http_port": 8080, **edge}
    profile = make_profile(
        tmp_path,
        edge=edge,
        event_sources={"audit": {"service": "app", "ts_field": "@timestamp", "where": {"logger_name": "shop.audit"}}},
    )
    (profile / "detections").mkdir()
    (profile / "detections/DET-SHOP-001.yaml").write_text(yaml.safe_dump(RULE_YAML))
    quiet = {**RULE_YAML, "id": "DET-SHOP-002", "match": {"audit.reason": "account_locked"}, "threshold": 1}
    del quiet["distinct"]
    (profile / "detections/DET-SHOP-002.yaml").write_text(yaml.safe_dump(quiet))
    if exercises is not None:
        (profile / "exercises.yaml").write_text(yaml.safe_dump({"exercises": exercises}))
    return profile


def jsonl(*lines: dict) -> str:
    return "\n".join(json.dumps(x) for x in lines) + "\n"


ATTACK = [line(1, order="o1"), line(2, order="o2"), line(3, order="o3")]
ORDINARY = [line(1, order="o1"), {**line(2), "audit.outcome": "SUCCESS"}]


def record(profile: Path, rule_id: str, name: str, lines: list[dict]) -> None:
    d = profile / "detections/tests" / rule_id
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(jsonl(*lines))


def test_recordings_say_whether_each_rule_fires_and_stays_silent(tmp_path):
    profile = detection_profile(tmp_path)
    record(profile, "DET-SHOP-001", "fires.jsonl", ATTACK)
    record(profile, "DET-SHOP-001", "silent.jsonl", ORDINARY)
    record(profile, "DET-SHOP-002", "fires.jsonl", ORDINARY)  # nothing here locks an account
    ctx = load_profile(profile)
    first, second = replay_recordings(ctx.spec_root, ctx.env)
    assert first["status"] == "PASS" and [c["ok"] for c in first["cases"]] == [True, True]
    assert second["status"] == "UNTESTED"  # no silent recording
    record(profile, "DET-SHOP-002", "silent.jsonl", ORDINARY)
    assert replay_recordings(ctx.spec_root, ctx.env)[1]["status"] == "FAIL"
    assert main(["detect-test", "--profile", str(profile)]) == ExitCode.CONTROL_FAILED


def test_a_recording_with_no_events_of_the_source_proves_nothing(tmp_path):
    profile = detection_profile(tmp_path)
    record(profile, "DET-SHOP-001", "fires.jsonl", ATTACK)
    record(profile, "DET-SHOP-001", "silent.jsonl", [{**line(1), "logger_name": "other"}])
    ctx = load_profile(profile)
    assert replay_recordings(ctx.spec_root, ctx.env)[0]["status"] == "FAIL"


def test_detect_reads_a_file_and_can_fail_on_an_alert(tmp_path, capsys):
    profile = detection_profile(tmp_path)
    log = tmp_path / "app.log"
    log.write_text("Started application\n" + jsonl(*ATTACK))
    assert main(["detect", "--profile", str(profile), "--input", str(log)]) == ExitCode.OK
    out = json.loads(capsys.readouterr().out)
    assert out["sources"]["audit"] == {"lines": 3, "events": 3, "dropped": 0}
    assert [a["rule_id"] for a in out["alerts"]] == ["DET-SHOP-001"]
    assert (
        main(["detect", "--profile", str(profile), "--input", str(log), "--fail-on-alert"]) == ExitCode.CONTROL_FAILED
    )
    assert (
        main(["detect", "--profile", str(profile), "--input", str(log), "-r", "DET-NOPE-001"]) == ExitCode.INVALID_SPEC
    )


EXERCISE = {
    "id": "EX-ENUM-001",
    "title": "Walk three orders of another user",
    "command": [sys.executable, "-c", "import os; print(os.environ['BLUEFORGE_TARGET'])"],
    "expect_fire": ["DET-SHOP-001"],
}


@pytest.mark.parametrize(
    "change, message",
    [
        ({"id": "ENUM-1"}, "exercise id"),
        ({"command": "python3 traffic.py"}, "argv"),
        ({"command": []}, "argv"),
        ({"expect_fire": ["DET-SHOP-009"]}, "unknown rule"),
        ({"timeout_seconds": 0}, "timeout_seconds"),
        ({"title": ""}, "title"),
    ],
)
def test_an_exercise_that_is_not_well_formed_is_refused(tmp_path, change, message):
    profile = detection_profile(tmp_path, [{**EXERCISE, **change}])
    with pytest.raises(SpecError, match=message):
        load_exercises(profile, rules_of(profile))


def test_two_exercises_cannot_share_an_id(tmp_path):
    profile = detection_profile(tmp_path, [EXERCISE, EXERCISE])
    with pytest.raises(SpecError, match="repeated"):
        load_exercises(profile, rules_of(profile))


@pytest.mark.parametrize("address", ["10.0.0.5", "203.0.113.9", "example.org", "0.0.0.0", ""])  # noqa: S104
def test_exercises_run_only_against_a_loopback_address(tmp_path, address):
    profile = detection_profile(tmp_path, [EXERCISE], connect_address=address)
    with pytest.raises(SpecError, match="loopback"):
        run_exercises(load_profile(profile), tmp_path / "runs")
    assert not (tmp_path / "runs").exists()


def test_the_target_url_is_the_loopback_listener(tmp_path):
    assert target_url(load_profile(detection_profile(tmp_path))) == "http://127.0.0.1:8080"


def run_with_logs(tmp_path, monkeypatch, exercises, lines):
    profile = detection_profile(tmp_path, exercises)
    monkeypatch.setattr(exercise, "SETTLE_SECONDS", 0)
    asked = []

    def logs(ctx, service, since=None):
        asked.append((service, since))
        return "plain line\n" + jsonl(*lines)

    monkeypatch.setattr(docker, "logs", logs)
    store, results = run_exercises(load_profile(profile), tmp_path / "runs")
    return store, results, asked


def test_an_exercise_passes_when_exactly_the_expected_rules_fire(tmp_path, monkeypatch):
    store, (result,), asked = run_with_logs(tmp_path, monkeypatch, [EXERCISE], ATTACK)
    assert result.status == Status.PASS and asked[0][0] == "app" and asked[0][1].endswith("Z")
    names = {o["name"]: o for o in result.observations}
    assert names["DET-SHOP-001 fires"]["note"].startswith("condition met after 3 matching event(s)")
    assert names["DET-SHOP-002 stays silent"]["ok"]
    run_dir = tmp_path / "runs" / store.run_id
    assert "http://127.0.0.1:8080" in (run_dir / "evidence/EX-ENUM-001/command.txt").read_text()
    assert len((run_dir / "evidence/EX-ENUM-001/events.jsonl").read_text().splitlines()) == 3
    assert json.loads((run_dir / "run.json").read_text())["kind"] == "exercise"
    assert verify_run(tmp_path / "runs", store.run_id) == []


def test_an_exercise_fails_when_the_expected_rule_misses_the_traffic(tmp_path, monkeypatch):
    _, (result,), _ = run_with_logs(tmp_path, monkeypatch, [EXERCISE], ORDINARY)
    assert result.status == Status.FAIL
    assert [o["name"] for o in result.observations if not o["ok"]] == ["DET-SHOP-001 fires"]


def test_ordinary_traffic_that_raises_a_rule_fails_its_exercise(tmp_path, monkeypatch):
    ordinary = {**EXERCISE, "id": "EX-USE-001", "expect_fire": []}
    _, (result,), _ = run_with_logs(tmp_path, monkeypatch, [ordinary], ATTACK)
    assert result.status == Status.FAIL
    assert [o["name"] for o in result.observations if not o["ok"]] == ["DET-SHOP-001 stays silent"]


def test_a_traffic_command_that_fails_fails_the_exercise(tmp_path, monkeypatch):
    broken = {**EXERCISE, "command": [sys.executable, "-c", "raise SystemExit(3)"]}
    _, (result,), _ = run_with_logs(tmp_path, monkeypatch, [broken], ATTACK)
    assert result.status == Status.FAIL and result.observations[0]["observed"] == 3


def test_scan_reads_each_source_once(tmp_path, monkeypatch):
    profile = detection_profile(tmp_path)
    calls = []
    monkeypatch.setattr(docker, "logs", lambda ctx, service, since=None: calls.append(service) or jsonl(*ATTACK))
    found = scan(load_profile(profile), rules_of(profile), "15m")
    assert calls == ["app"] and len(found.alerts) == 1
