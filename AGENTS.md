# Working in this repository

Rules for anyone (person or coding agent) changing BlueForge.

## Evidence rules

- A result is real only if it was produced by `blueforge verify` or
  `blueforge drill` and its run directory passes `blueforge report`
  integrity checks. Never edit files under `runs/` or `evidence/runs/`.
- Only `blueforge publish` moves a run into `evidence/`. It refuses runs from
  a modified working tree; commit first, then run, then publish.
- `NOT_TESTED` is not a pass. Do not mark AWS, Prowler or CloudWatch results
  as verified unless they ran against a real, authorized account.
- Numbers in docs, commit messages and the website come from a committed run;
  cite its run ID.

## Safety rules

- No AWS resource is created, changed or destroyed without the owner's
  explicit approval of `docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md`. Never use
  root-account credentials.
- Never weaken a control on a public workload to demonstrate detection. Cloud
  drills use the unattached canary security group only.
- The seeded insecure fixture (`tests/fixtures/compose.insecure.yaml`,
  `environments/lab-insecure.yaml`) is for local negative tests only. Its
  ports stay on loopback.
- Secrets live only in `.secrets/` (generated, git-ignored). Workloads read
  secrets from files (`*_FILE`), never from environment values.

## Code rules

- Controls are data, checks are code. A control file may only select a
  registered check type and pass validated parameters. New behaviour means a
  new check type in `blueforge/checks/` with unit tests, including a case
  where the check must fail.
- Checks build argv lists from validated parameters; no shell strings.
- Every check writes evidence through `EvidenceStore.write` (redacted and
  hashed). A conclusion without evidence becomes `ERROR`.
- WAF exclusions follow `docs/WAF_TUNING.md`: one rule, one argument, one
  endpoint, a corpus case that needs it, and a case proving it does not apply
  elsewhere.

## Commands

```sh
make up | verify | drills | test | test-integration | lint
uv run blueforge validate      # spec validation only
uv run blueforge check-evidence
```
