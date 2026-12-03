# Final acceptance

State on 2026-12-03. Statuses:
- **PASS**: verified by a committed run or by recorded command output.
- **FAIL**: verified and not met.
- **PARTIAL**: part verified; the rest is stated.
- **BLOCKED**: waits on an owner decision or approval.
- **NOT_TESTED**: built, never executed against its target.

Sections are separate claims and are never combined into one score. A PASS
holds for the commit named with it; a later commit gets a new run before it
inherits the claim. Command output (tests, linters, scanners) for one clean
commit is in [`docs/verification/25571a959144/`](verification/25571a959144/SUMMARY.txt),
recorded by `scripts/record-verification.sh`.

## 1. Local (Docker Compose stack)

| Item | Status | Evidence |
|---|---|---|
| Local controls (16 defined for `local`) | **PASS** 16 of 16 at `25571a9` | `20261203T050840Z-verify-local-0b4b6b` |
| Reproduction from a fresh clone | **PASS** on `86b8905`; later commits not re-cloned | `20261202T154221Z-verify-local-fa2ccd` |
| Negative tests (a seeded insecure stack must fail) | **PASS** at `25571a9`: 2 tests | `docs/verification/25571a959144/pytest-integration.txt` |
| WAF tuning at paranoia level 2 | **PASS**: 5 false positives → 0, attacks still blocked | `…e925ec` → `…b0449f`, [WAF_TUNING.md](WAF_TUNING.md) |
| FND-001 (fixable HIGH CVEs in the edge image) | **PASS** closed by retest | `…22c14d` → `…3a4f91`, [FINDINGS.md](FINDINGS.md) |
| Unit tests (runner, AWS logic on stubbed responses, plan gate, site, evidence tamper) | **PASS** at `25571a9`: 154 tests | `docs/verification/25571a959144/pytest-unit.txt` |
| Go tests (sample API) | **PASS** at `25571a9` | `docs/verification/25571a959144/go-test.txt` |

## 2. Host (Linux baseline)

| Item | Status | Evidence |
|---|---|---|
| Ansible baseline in an AL2023 container | **PASS** at `25571a9` for the 17 file-scope items: the unhardened container fails 10, the hardened one fails none. The 9 runtime and cloud items need EC2 | `20261203T051133Z-verify-linux-lab-d47d96` → `20261203T051608Z-verify-linux-lab-4585bf`, [LINUX_BASELINE.md](LINUX_BASELINE.md) |
| Baseline idempotency | **PASS** at `25571a9`: 16 changed, then 0; exit codes and host coverage asserted | `20261203T051254Z-drill-baseline-1f87cc` |
| ansible-lint, production profile | **PASS** at `25571a9`: 0 failures | `docs/verification/25571a959144/ansible-lint.txt` |
| EC2 host audit (LNX-102), systemd, firewall, kernel and EC2 controls | **NOT_TESTED** | The container cannot verify these; they need the EC2 instance |

## 3. AWS

Nothing has been deployed. No AWS resource exists and no cost has been
incurred. Unit tests of the AWS logic use stubbed API responses: they show
how a check decides and are not cloud evidence.

| Item | Status | Note |
|---|---|---|
| AWS CLI | **PASS** | Repaired with owner approval on 2026-12-03: `aws-cli/2.43.2` (Homebrew), arm64 |
| Session Manager plugin | **BLOCKED** | The Homebrew cask needs an administrator password (`sudo`), which only the owner can enter: `brew install --cask session-manager-plugin` |
| Non-root SSO profile `blueforge`, budget, approved CIDR, alert e-mail | **BLOCKED** | [OWNER_ACTIONS.md](OWNER_ACTIONS.md) steps 3–5 |
| Cost plan | **PASS** (document) | Dec 6–13 window, ≈ $7.67 (≈ $8.44 with 10% VAT), daily cumulative table, Dec 13 deadline. [CLOUD_COST_AND_DEPLOYMENT_PLAN.md](CLOUD_COST_AND_DEPLOYMENT_PLAN.md) |
| Terraform static checks | **PASS** at `25571a9` | `docs/verification/25571a959144/terraform-validate.txt`, `trivy-terraform.txt`. Trivy: two CRITICAL AWS-0104 accepted as EXC-002; open LOW/MEDIUM listed there |
| Plan review gate | **PASS** on synthetic plans (unit tests); **NOT_TESTED** on a real plan | `blueforge plan-review` |
| Provisioning (`terraform apply`) | **BLOCKED** | Needs the owner's explicit approval of the reviewed plan; budget approval is not apply approval |
| Network: security groups, external scan, instance settings (NET-101, NET-103, NET-111, HST-101) | **NOT_TESTED** | |
| SSM (SSM-001), TLS and WAF on EC2 | **NOT_TESTED** | Private lab CA; never described as publicly trusted |
| Terraform drift (DRF-101) | **NOT_TESTED** | |

## 4. IAM and OIDC

| Item | Status | Note |
|---|---|---|
| Three separate identities (operator SSO, EC2 runtime role, read-only CI verifier) | **PASS** (design, Terraform validated) | `infra/terraform/iam.tf` |
| Runtime and verifier grants contain no wildcard, IAM-write, PassRole, STS or execution action | **PASS** (unit test over the real `iam.tf` grants) | `tests/unit/test_plan_review.py` |
| Verifier trust: GitHub OIDC immutable subject (`repo:OWNER@ID/REPO@ID:environment:aws-lab:job_workflow_ref:…`), exact `StringEquals`, `aud` = `sts.amazonaws.com` | **PASS** (design); **NOT_TESTED** against a real token | Claims-only run (no AWS call) planned before apply: [OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 8 |
| Real token claims (claims-only run, no AWS call) | **BLOCKED** | Needs the owner's repository settings: OIDC subject template and the `aws-lab` environment ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 8) |
| Denial of other branches, workflows, environments | **NOT_TESTED** | Needs the deployed role and a real token |
| IAM simulation and DryRun denials (IAM-201–204) | **NOT_TESTED** | Simulated and executed checks are labelled separately in evidence |
| Deployer permissions | **Accepted exception** | `AdministratorAccess` for the window, EXC-003 |

## 5. Detection

| Item | Status | Evidence |
|---|---|---|
| Drill A: WAF block → audit record → DET-WAF-001 | **PASS** at `25571a9`; send → audit record 303–312 ms (local, 0.5 s polling) | `20261203T050907Z-drill-waf-4ba1fe` |
| Drill B: authorization-denial burst → DET-APP-001 → token revoked | **PASS** at `25571a9`; first request → alert 0.43 s (local) | `20261203T050909Z-drill-authz-87e88b` |
| Drill C: canary security-group change → CloudTrail → EventBridge → SNS | **NOT_TESTED** | A match is not a notification: delivery counts only when the SNS→SQS message arrives, e-mail only when the owner confirms it |
| CloudTrail and CloudWatch delivery, alert destinations (LOG-101, LOG-102, DET-101) | **NOT_TESTED** | |
| Runbooks RB-001, RB-002 | **PASS** (exercised by drills A and B, local) | `runbooks/` |
| Runbook RB-003 (security-group change) | **NOT_TESTED** | Needs drill C |

## 6. Vulnerability assessment

| Item | Status | Evidence |
|---|---|---|
| Image and configuration scans (VUL-001, VUL-002) | **PASS** at `25571a9`, VUL-002 with the two AWS-0104 findings under EXC-002 | `20261203T050840Z-verify-local-0b4b6b` |
| Secrets (SEC-001 history, SEC-002 tracked files, LOG-002 log canary) | **PASS** at `25571a9` | same run |
| Prowler against the AWS account (VUL-101) | **NOT_TESTED** | Image `prowlercloud/prowler:5.53.0` pinned by digest; runs from the operator machine, never from EC2 |

## 7. CI

| Item | Status | Note |
|---|---|---|
| Workflows lint clean | **PASS** at `25571a9`: actionlint 0 errors, zizmor 0 findings | `docs/verification/25571a959144/actionlint.txt`, `zizmor.txt`. Lint is not a CI pass |
| CI run on GitHub | **PASS** at `c830483`: all four jobs (lint and unit tests, full-history gitleaks, Ansible baseline in AL2023, local stack with strict verification, drills and negative tests) | [run 47048783071](https://github.com/tranlynhathao/blueforge/actions/runs/47048783071). Earlier runs kept as recorded: a failure at `57686a3` (integration collection imported boto3; fixed in `223aa57`) and a cancellation at `223aa57` (apt install stalled; bounded in `c830483`). [`evidence/ci-runs.json`](../evidence/ci-runs.json) |
| Cloud verification workflow | **NOT_TESTED** | Needs the deployed lab |

## 8. Independent review

Two read-only review sessions run by an AI model, not by a person, on
`92a82fd` and `d92c3c4`. This is not an independent human audit. Review 1
found 2 High, 10 Medium and 3 Low issues; review 2 rated the handling of each
(fixed, partial, accepted) and found 2 High, 4 Medium and 3 Low new issues in
the fixes, plus two policy details checked against AWS documentation. All High findings are fixed. Every finding, its handling, fix
commits and what is still open: [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md).

| Item | Status |
|---|---|
| Review 1 findings handled | **PASS**: fixed, or accepted as EXC-003; open items listed |
| Review 2 findings handled | **PASS**: fixed, or accepted as EXC-004; open items listed |
| Re-review of the review 2 fixes | **NOT_TESTED** |

## 9. Public repository

| Item | Status | Note |
|---|---|---|
| History audit before the first push | **PASS** | gitleaks over every commit and the tree: no leaks; no private paths, personal e-mail or tool attribution in any commit or file |
| Author e-mail | **PASS** | History rewritten once to the GitHub no-reply address and re-signed; run records keep their original hashes, mapped in [`evidence/commit-map.json`](../evidence/commit-map.json) |
| Private repository and push | **PASS** | `tranlynhathao/blueforge`, private, created 2026-12-03; only `main` pushed. Actions on a private repository draw on the account's included minutes (GitHub Free: $12 of compute a month); the three runs used about 67 job-minutes in total |
| Public visibility | **BLOCKED** | Needs a separate release audit and the owner's approval |

## 10. Website

| Item | Status | Note |
|---|---|---|
| Build from committed evidence; refuses tampered evidence and broken references | **PASS** at `25571a9` | `blueforge site`, `docs/verification/25571a959144/pytest-unit.txt` (site tests) |
| Accessibility and contrast | **PARTIAL** | Earlier check: axe 0 serious or critical issues on 6 pages, text contrast ≥ 5.5:1. That output was not recorded, so it is not repeated as a PASS here |
| GitHub Pages publication | **BLOCKED** | Needs the owner's approval; the site would stay up after teardown |

## 11. Demo

| Item | Status | Note |
|---|---|---|
| Demo script | **PASS** (document) | [DEMO.md](DEMO.md) |
| Recording | **NOT_TESTED** | No footage exists and none will be simulated |

## 12. Operational cleanup

| Item | Status | Note |
|---|---|---|
| Exceptions with owner and review date | **PASS** (documented) | EXC-001 to EXC-004 in [EXCEPTIONS.md](EXCEPTIONS.md) |
| Teardown, `blueforge aws-leftovers`, independent cost check | **NOT_TESTED** | Nothing deployed; nothing to remove. Plan: [CLOUD_COST_AND_DEPLOYMENT_PLAN.md](CLOUD_COST_AND_DEPLOYMENT_PLAN.md) section 7 |
| Retained after teardown | **NOT_TESTED** | Expected: the AWS Budgets budget and the owner's Identity Center setup (both free) |

## Not claimed

- Production security experience.
- PCI DSS, ISO 27001 or CIS certification or compliance.
- Public trusted HTTPS for the lab.
- Any cloud result before AWS runs are published.
- CI passing before a workflow has actually run.
- Manual authorship from signed commits: a signature shows which key made a commit, not who wrote it.
