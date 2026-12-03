# Final acceptance

State on 2026-12-03, commit of this file. Statuses:
- **PASS**: verified by a committed run or a recorded check.
- **FAIL**: verified and not met.
- **PARTIAL**: part verified, the rest stated.
- **BLOCKED**: waits on an owner decision.
- **NOT_TESTED**: built, never executed against its target.

The four sections are separate claims and are not combined.

## 1. Local

| Item | Status | Evidence |
|---|---|---|
| Local controls (16 defined for `local`) | **PASS** 16 of 16 | `20261203T032359Z-verify-local-bc3aa1` (commit `91b4e14`) |
| Reproduction from a fresh clone | **PASS** on `86b8905`; later commits not re-cloned | `20261202T154221Z-verify-local-fa2ccd`, drills `…edd984`, `…a4d609` |
| Drill A: WAF block → audit record → DET-WAF-001 | **PASS**; send → audit record 541–554 ms (local, 0.5 s polling) | `20261203T024923Z-drill-waf-96013c` |
| Drill B: authorization-denial burst → DET-APP-001 → token revoked | **PASS**; first request → alert 0.22 s (local) | `20261203T024926Z-drill-authz-ebf434` |
| Negative tests (seeded insecure stack must fail) | **PASS** (2 integration tests; pytest output, not a published run) | `tests/integration/` |
| WAF tuning at paranoia level 2 | **PASS**: 5 false positives → 0, attacks still blocked | `…e925ec` → `…b0449f`, [WAF_TUNING.md](WAF_TUNING.md) |
| FND-001 (9 fixable HIGH CVEs in edge image) | **PASS** closed by retest | `…22c14d` → `…3a4f91`, [FINDINGS.md](FINDINGS.md) |
| Linux baseline (Ansible) in an AL2023 container | **PARTIAL**: 17 file-scope items pass, and the unhardened container fails 10 of them. The 9 runtime and cloud items need EC2 and are not tested | `…0af377`, `…807d0f`, [LINUX_BASELINE.md](LINUX_BASELINE.md) |
| Baseline idempotency | **PASS**: 16 changed, then 0 | `20261203T023053Z-drill-baseline-4a69f5` |
| Unit tests (runner, AWS logic with stubbed responses, site, plan review) and Go tests | **PASS**: 113 Python tests, Go tests | `uv run pytest -q`, `go test ./...` |
| Published evidence integrity | **PASS**: 0 problems | `uv run blueforge check-evidence` |
| Evidence website build | **PASS**: builds from `evidence/` and refuses tampered evidence and broken references. axe reports 0 serious or critical issues on the 6 checked pages, and text contrast is at least 5.5:1 in light and dark modes | `blueforge/website/`, `tests/unit/test_website.py` |

## 2. Cloud (AWS)

Nothing has been deployed. Every AWS control is NOT_TESTED. Unit tests of
the AWS logic use stubbed API responses: they show how a check decides, and
they are not cloud evidence.

| Item | Status | Note |
|---|---|---|
| AWS CLI on the owner machine | **BLOCKED** | Fails with a shared-library mismatch; fix is `brew upgrade awscli` ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 1) |
| Non-root SSO identity, budget, CIDR, e-mail | **BLOCKED** | Owner actions 3–5 |
| Cost plan | **PASS** (document) | ≈ $7.67 for 8 days, ≈ $8.44 with 10% VAT; under $15. Budget alerts are not a cap. [CLOUD_COST_AND_DEPLOYMENT_PLAN.md](CLOUD_COST_AND_DEPLOYMENT_PLAN.md) |
| Provisioning (`terraform apply`) | **BLOCKED** | Owner approval of the plan |
| Terraform static checks | **PASS** | `terraform validate`; Trivy: no HIGH/CRITICAL except AWS-0104 under EXC-002. Open LOW/MEDIUM: AWS-0089 S3 access logging (2), AWS-0162 CloudTrail to CloudWatch Logs, AWS-0014 multi-region trail, AWS-0178 VPC flow logs |
| Plan review automation | **PASS** (unit tests on synthetic plans); not yet run on a real plan | `blueforge plan-review` |
| IAM: runtime, verifier, DryRun denial (IAM-201–204) | **NOT_TESTED** | Simulation and execution are labelled separately in the evidence |
| Security groups, external port scan, instance settings (NET-101, NET-103, NET-111, HST-101) | **NOT_TESTED** | |
| EC2 host audit (LNX-102), SSM (SSM-001) | **NOT_TESTED** | |
| TLS and WAF on EC2 (TLS-001, WAF-001 in `aws`) | **NOT_TESTED** | Private lab CA; never described as publicly trusted |
| CloudTrail, CloudWatch delivery, detection drift (LOG-101, LOG-102, DET-101) | **NOT_TESTED** | |
| Drill C (canary security group) | **NOT_TESTED** | Notification counts only after SNS→SQS delivery; e-mail only when the owner confirms it arrived |
| Prowler (VUL-101) | **NOT_TESTED** | Image `prowlercloud/prowler:5.53.0` pinned by digest; started offline with the check's hardening flags; no scan run |
| Terraform drift (DRF-101) | **NOT_TESTED** | |
| Teardown and post-destroy verification | **NOT_TESTED** | `terraform destroy`, `blueforge aws-leftovers`, console checks |

## 3. Release

| Item | Status | Note |
|---|---|---|
| CI workflows | **PARTIAL**: written and linted (`actionlint`, `zizmor` 0 findings); **never run** | `.github/workflows/`. CI is not reported as passing |
| Repository publication | **BLOCKED** | Owner chooses visibility and approves the push ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 8) |
| Site hosting | **BLOCKED** | No paid hosting or domain; options listed in OWNER_ACTIONS step 9 |
| Independent review | see section 5 | |
| Demo | **PARTIAL**: script written, no recording | [DEMO.md](DEMO.md). No footage exists, and none will be simulated |
| Release tag | **NOT_TESTED** | Created only with the push |

## 4. Operational

| Item | Status | Note |
|---|---|---|
| Runbooks RB-001, RB-002 | **PASS** (exercised by drills A and B, local) | `runbooks/` |
| Runbook RB-003 (security-group change) | **NOT_TESTED** | Needs drill C |
| Secrets handling (SEC-001 history scan, SEC-002 tracked files, LOG-002 log canary) | **PASS** | `…bc3aa1` |
| Exceptions with owner and review date | **PASS** (documented) | EXC-001 writable edge root FS; EXC-002 destination-open egress, narrowed by removing DNS egress |
| Monitoring and alerting in AWS | **NOT_TESTED** | |

## 5. Independent review

Pending: a read-only review by a separately run reviewer (Codex CLI) is in progress.
Its findings and their handling will be recorded here.

## 6. Not claimed

- Production security experience.
- PCI DSS, ISO 27001 or CIS certification or compliance.
- Public trusted HTTPS for the lab.
- Any cloud result before AWS runs are published.
- CI passing before a workflow has actually run.
