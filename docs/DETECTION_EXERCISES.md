# Detection rules for another project, measured against traffic

A profile ([AUDIT_ANOTHER_PROJECT.md](AUDIT_ANOTHER_PROJECT.md)) can also carry
detection rules for the project it describes. BlueForge then answers three
questions about them, with the same rule files each time:

| Question | Command | Needs |
|---|---|---|
| Did anything fire in the last hours? | `blueforge detect --profile DIR --since 2h` | the running project, or `--input FILE` |
| Do the rules still behave as recorded? | `blueforge detect-test --profile DIR --strict` | nothing (runs in CI) |
| Which attack patterns do the rules see, and which do they miss? | `blueforge exercise --profile DIR` | the running project, on a loopback address |

The reason for the third question: a rule that was never run against the
behaviour it describes is a guess. Scanners and scripted clients, including the
ones driven by a language model, change their payloads freely, so a rule keyed
to a payload is the first thing they get past. What they cannot hide is what
they do to the application: many refusals, many accounts, many objects. The
rules here count that, in the events the application itself logs.

## What a profile holds

```text
profiles/payproof/
  environment.yaml          event_sources: which service logs the events
  detections/*.yaml         the rules
  detections/tests/<RULE>/  recorded events: fires*.jsonl and silent*.jsonl
  exercises.yaml            traffic to run and the rules each one must raise
  traffic.py                the traffic (ordinary use and attack patterns)
```

An event source is the JSON log of one Compose service, narrowed to the lines
that are events:

```yaml
event_sources:
  audit:
    service: app
    ts_field: "@timestamp"
    where: {logger_name: payproof.audit}
```

A rule counts events of one source per group inside a sliding window. `match`
values may be a list (any of them), and `distinct` counts different values of
a field instead of events:

```yaml
id: DET-PAY-002
kind: threshold
source: audit
match: {audit.outcome: DENIED, audit.reason: foreign_transfer}
group_by: audit.user_id
distinct: audit.transfer_id    # three different transfers, not three requests
threshold: 3
window_seconds: 3600
```

Each rule file also states its `rationale`, its known `false_positives` and
the `evasion` that stays under it.

## Recordings

`detections/tests/<RULE>/` holds log lines exactly as the application wrote
them. Every `fires*.jsonl` must raise the rule and every `silent*.jsonl` must
not; a rule without both kinds is `UNTESTED`, which `--strict` treats as an
error. A recording that contains no event of the rule's source fails, so an
empty file cannot pass as "silent".

For PayProof each rule has four kinds of recording: the attack, the same
attack stopped exactly at the threshold, the same attack stopped one step
below it, and ordinary use. The last two are what stop a rule from being
loosened or tightened without anyone noticing.

## Exercises

`blueforge exercise` runs each command of `exercises.yaml` in the profile
directory, waits two seconds, reads what the event sources logged since the
command started and evaluates every rule on it. The rules named in
`expect_fire` must raise an alert and every other rule must stay silent, so
ordinary traffic is an exercise with an empty list. The result is an evidence
run like any other (`blueforge report`, hashes in `manifest.json`), with the
events, the alerts and the command output of each exercise.

Two limits are built in:

- The target must be a loopback address. An exercise sends attack-shaped
  traffic; the command refuses anything else before it starts.
- The command is an argv list started in the profile directory, never a shell
  string. A profile is code: read `exercises.yaml` and the traffic script of a
  profile you did not write before running it.

## Worked example: PayProof

PayProof is a transfer API with an approval step signed by a device key. Its
audit events carry the action, the outcome, a reason code, the user and the
source address. Seven rules were written for them:

| Rule | Fires when, per group | Group |
|---|---|---|
| DET-PAY-001 | 5 refused objects in 60 s | account |
| DET-PAY-002 | 3 different transfers of other users in 1 h | account |
| DET-PAY-003 | 8 failed sign-ins in 60 s | source address |
| DET-PAY-004 | a sign-in refused because the account is locked | account |
| DET-PAY-005 | 10 tokens that are not valid in 60 s | source address |
| DET-PAY-006 | 3 refused approvals in 10 min | account |
| DET-PAY-007 | 5 approvals of closed transfers in 60 s | account |

### Exercises, 2026-12-25

Run `20261225T130239Z-exercise-payproof-7c9617` (`run.json` and `results.json`
are kept in `profiles/payproof/recorded/`), PayProof at `c10c638`, BlueForge at
`da294ce`, both clean:

| Exercise | Traffic | Expected | Result |
|---|---|---|---|
| EX-USE-001 | two users: sign in, create, read and cancel a transfer; one mistyped password, one stale link, one expired token | nothing | nothing fired |
| EX-ENUM-001 | 12 guessed transfer ids and 3 foreign statements, as fast as the API answers | 001 | fired after the 5th refusal, within a second |
| EX-ENUM-002 | 3 existing transfers of another user, one request every 20 s | 002 | fired on the 3rd transfer, 40 s; 001 silent |
| EX-AUTH-001 | one guessed password on 16 usernames (4 real, 12 unknown) | 003 | fired after the 8th failure; no account locked |
| EX-AUTH-002 | 6 wrong passwords for one account | 004 | fired on the 6th attempt, the first one refused by the lock |
| EX-AUTH-003 | 12 well-formed tokens that were never issued | 005 | fired after the 10th |
| EX-APPR-001 | 6 approvals with a session but no device key | 006 | fired after the 3rd |
| EX-APPR-002 | 8 approvals of a cancelled transfer | 007 | fired after the 5th |

8 of 8 as expected. Every alert was raised only by its own exercise.

### Traffic the rules were not written for

Two other sources of attack traffic were run against the same lab and the
rules evaluated on what PayProof logged.

| Traffic | Events | Rules that fired |
|---|---|---|
| PayProof's own black-box attack suite (39 tests: access control, approval, replay and races, input handling) | 117 | 001, 006, 007 |
| A two-identity access-control check of five objects by an external tool (20 requests, 2 refusals) | 5 | none |

The first run is how DET-PAY-006 and DET-PAY-007 came to exist: with the first
five rules only DET-PAY-001 fired, and the suite's eleven refused approvals
and sixteen approvals of closed transfers, the attacks on the step that moves
money, raised nothing.

The second run is a miss, and stays one. A careful check of two objects causes
two refusals; every rule here needs at least three of something. Lowering
DET-PAY-002 to one foreign transfer would catch it and would also alert on
every mistyped or forwarded link.

### What changed in PayProof

Writing the rules found two things the application did not log (PayProof
finding F-17): audit events had no source address, so failures spread over
many usernames had nothing in common, and a request with a token that was not
valid was not logged at all. DET-PAY-003 and DET-PAY-005 exist only because
both were fixed.

### Are the recordings worth anything?

Each rule was changed in a copy of the profile (threshold one lower, one
higher, each reason removed in turn, `distinct` removed) and the recordings
replayed: 18 of 18 changes made `detect-test` fail. The first attempt caught
13 of 16; the three that passed showed recordings that held more events than
the threshold needs, and a rule with six reasons of which the recordings
contained one.

## Limits

- **One machine, one lab.** Everything above ran against a project started
  with Docker Compose on loopback. Nothing here has seen production traffic,
  so the thresholds are starting points, not tuned values: the only ordinary
  traffic they were checked against is one scripted session of two users.
- **Batch, not streaming.** `detect` evaluates what is in the log when it is
  run. It does not watch a log, send an alert or keep state between runs. Run
  from cron it reports within its interval; a log pipeline with its own rule
  engine is the tool for anything faster.
- **Threshold rules only.** No sequence of different events, no baseline per
  user, no join between sources.
- **Evasion is stated, not solved.** Each rule file lists how to stay under
  it. Requests spread over several accounts or several source addresses are
  not grouped by any rule here.
- **Source address.** In the lab every client on the host appears as the
  Docker gateway address. Behind a reverse proxy the application would log the
  proxy unless it trusts a forwarded header from that proxy only.
- **The events must exist.** A rule can only count what the application logs.
  PayProof logs refusals with reason codes; an application that logs only HTTP
  status lines supports fewer and weaker rules.
