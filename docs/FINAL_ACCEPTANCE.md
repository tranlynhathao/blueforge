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
commit is in [`docs/verification/a45b123c3f9e/`](verification/a45b123c3f9e/SUMMARY.txt),
recorded by `scripts/record-verification.sh`; the previous record,
[`docs/verification/25571a959144/`](verification/25571a959144/SUMMARY.txt), is kept.
Evidence runs (local stack, container baseline) were last published at
`25571a9`; later commits changed the AWS code paths, the plan gate, the
evidence checks and the site, not the stack or the baseline, and CI re-runs
the stack with strict verification on every push.

## 1. Local (Docker Compose stack)

| Item | Status | Evidence |
|---|---|---|
| Local controls (16 defined for `local`) | **PASS** 16 of 16 at `25571a9` | `20261203T050840Z-verify-local-0b4b6b` |
| Reproduction from a fresh clone | **PASS** on `86b8905`; later commits not re-cloned | `20261202T154221Z-verify-local-fa2ccd` |
| Negative tests (a seeded insecure stack must fail) | **PASS** at `a45b123`: 2 tests | `docs/verification/a45b123c3f9e/pytest-integration.txt` |
| WAF tuning at paranoia level 2 | **PASS**: 5 false positives → 0, attacks still blocked | `…e925ec` → `…b0449f`, [WAF_TUNING.md](WAF_TUNING.md) |
| FND-001 (fixable HIGH CVEs in the edge image) | **PASS** closed by retest | `…22c14d` → `…3a4f91`, [FINDINGS.md](FINDINGS.md) |
| Unit tests (runner, AWS logic on stubbed responses, plan gate, site, evidence tamper) | **PASS** at `a45b123`: 242 tests | `docs/verification/a45b123c3f9e/pytest-unit.txt` |
| Go tests (sample API) | **PASS** at `a45b123` | `docs/verification/a45b123c3f9e/go-test.txt` |

## 2. Host (Linux baseline)

| Item | Status | Evidence |
|---|---|---|
| Ansible baseline in an AL2023 container | **PASS** at `25571a9` for the 17 file-scope items: the unhardened container fails 10, the hardened one fails none. The 9 runtime and cloud items need EC2 | `20261203T051133Z-verify-linux-lab-d47d96` → `20261203T051608Z-verify-linux-lab-4585bf`, [LINUX_BASELINE.md](LINUX_BASELINE.md) |
| Baseline idempotency | **PASS** at `25571a9`: 16 changed, then 0; exit codes and host coverage asserted | `20261203T051254Z-drill-baseline-1f87cc` |
| ansible-lint, production profile | **PASS** at `a45b123`: 0 failures | `docs/verification/a45b123c3f9e/ansible-lint.txt` |
| Deploy play checks its target before copying secrets; staged tarballs removed on failure | **PASS** (static test); **NOT_TESTED** on EC2 | `tests/unit/test_ansible_static.py` |
| EC2 host audit (LNX-102), systemd, firewall, kernel and EC2 controls | **NOT_TESTED** | The container cannot verify these; they need the EC2 instance |

## 3. AWS

Nothing has been deployed. No AWS resource exists and no cost has been
incurred. Unit tests of the AWS logic use stubbed API responses: they show
how a check decides and are not cloud evidence.

| Item | Status | Note |
|---|---|---|
| AWS CLI | **PASS** | Repaired with owner approval on 2026-12-03: `aws-cli/2.43.2` (Homebrew), arm64 |
| Session Manager plugin | **PASS** | Installed by the owner; checked on 2026-12-03: `session-manager-plugin 1.2.896.0`, arm64, self-check "installed successfully" |
| Non-root SSO profile `blueforge`, budget, approved CIDR, alert e-mail | **BLOCKED** | [OWNER_ACTIONS.md](OWNER_ACTIONS.md) steps 3–5 |
| Cost plan | **PASS** (document) | One session of at most 8 hours on one day between Dec 6 and Dec 13, destroyed the same day; upper bound ≈ $1.35 (≈ $1.49 with 10% VAT); stop rules for blocked steps; $15 budget as an alert only. [CLOUD_COST_AND_DEPLOYMENT_PLAN.md](CLOUD_COST_AND_DEPLOYMENT_PLAN.md) |
| Terraform static checks | **PASS** at `a45b123` | `docs/verification/a45b123c3f9e/terraform-validate.txt`, `trivy-terraform.txt`. Trivy: two CRITICAL AWS-0104 accepted as EXC-002; open LOW/MEDIUM listed there |
| Plan review gate | **PASS** on synthetic plans (unit tests, modelled on the provider schema); **NOT_TESTED** on a real plan | `blueforge plan-review --plan`; also checks the Terraform source |
| Policies as applied | **NOT_TESTED** | `blueforge plan-review --state` right after apply; a failure means destroy ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 7) |
| Provisioning (`terraform apply`) | **BLOCKED** | Needs the owner's explicit approval of the reviewed plan; budget approval is not apply approval |
| Network: security groups, external scan, instance settings (NET-101, NET-103, NET-111, HST-101) | **NOT_TESTED** | |
| SSM (SSM-001), TLS and WAF on EC2 | **NOT_TESTED** | Private lab CA; never described as publicly trusted |
| Terraform drift (DRF-101) | **NOT_TESTED** | |

## 4. IAM and OIDC

| Item | Status | Note |
|---|---|---|
| Three separate identities (operator SSO, EC2 runtime role, read-only CI verifier) | **PASS** (design, Terraform validated) | `infra/terraform/iam.tf` |
| Runtime and verifier grants contain no wildcard, IAM-write, PassRole, STS or execution action, and name only lab resources | **PASS** (unit tests; the real Terraform source passes the source check) | `tests/unit/test_plan_review.py` |
| GitHub environment with required reviewers | **Not available** | Environments are not offered for this private repository on the account's plan; no plan was bought and visibility was not changed. Replaced by: manual dispatch on `main` only, exact claim conditions, a read-only role, no secrets or `id-token` in pull-request workflows |
| Verifier trust: seven exact `StringEquals` conditions (aud, immutable `sub` `repo:OWNER@ID/REPO@ID:ref:refs/heads/main`, repository_id, repository_owner_id, ref, job_workflow_ref, actor_id) from `infra/terraform/github-oidc.json` | **PASS** (design; the plan gate compares the rendered trust with the file) | `infra/terraform/iam.tf` |
| Real token claims (claims-only run, no AWS call) | **PASS** at `5cea8fb`: all seven values matched; no `environment` claim; only selected claims recorded, never the token | [run 47104360813](https://github.com/tranlynhathao/blueforge/actions/runs/47104360813), [`evidence/ci-runs.json`](../evidence/ci-runs.json) |
| STS accepts the trust; other branches, workflows and actors are denied | **NOT_TESTED** | Needs the deployed role |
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
| Workflows lint clean | **PASS** at `a45b123`: actionlint 0 errors, zizmor 0 findings (2 documented ignores: repository secrets in the manual cloud workflow, no environments available) | `docs/verification/a45b123c3f9e/actionlint.txt`, `zizmor.txt`. Lint is not a CI pass |
| CI run on GitHub | **PASS** at `b7c65e5` ([run 47271578247](https://github.com/tranlynhathao/blueforge/actions/runs/47271578247)), and before it at `a45b123`: all four jobs (lint and unit tests, full-history gitleaks, Ansible baseline in AL2023, local stack with strict verification, drills and negative tests) | [run 47128829797](https://github.com/tranlynhathao/blueforge/actions/runs/47128829797). The run on `b6dd931` failed (a made-up test value in history, now exempted by exact fingerprint; a Galaxy download timeout). Every run, including the failure at `57686a3` and the cancellation at `223aa57`, is in [`evidence/ci-runs.json`](../evidence/ci-runs.json) |
| Cloud verification workflow | **NOT_TESTED** | Needs the deployed lab |

## 8. Independent review

Seven read-only review sessions run by an AI model, not by a person, on
`92a82fd`, `d92c3c4`, `5cea8fb` (the release candidate), `a3d313e`,
`b6dd931`, `0c59b33` and `0ad231c` (the last two short pre-deployment checks
limited to deployment blockers). This is not an independent human audit. Each round found gaps that
the previous fixes left, mostly in the plan gate. Every High finding is fixed,
except that policies Terraform renders only at apply time are verified right
after apply rather than before it (R4-H1). Every finding, its status (fixed,
accepted with the residual stated, deferred, open), the fix commits and what
is still open: [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md).

| Item | Status |
|---|---|
| Review 1 findings handled | **PASS**: fixed, or accepted as EXC-003; open items listed |
| Review 2 findings handled | **PASS**: fixed, or accepted as EXC-004; open items listed |
| Review 3 (release candidate `5cea8fb`) findings handled | **PASS**: 2 High fixed; Medium and Low fixed, or accepted with the residual stated; the drill C race deferred |
| Review 4 (fixes, `a3d313e`) findings handled | **PARTIAL**: fixed, except the new High (apply-time policies), which is closed only after apply by the state check |
| Review 5 (fixes, `b6dd931`) findings handled | **PASS**: 2 High, 2 Medium, 2 Low fixed (`0c59b33`, `a45b123`), with tests; two residuals accepted |
| Review 6 (pre-deployment, `0c59b33`) findings handled | **PASS**: 4 blocking fixed with tests in `e886901` (unrendered policy references, set operators on source conditions, state check coverage, SNS default policy); 1 non-blocking accepted |
| Review 7 (final pre-deployment, `0ad231c`) findings handled | **PASS**: no false rejection of the real configuration; 2 gate gaps fixed with tests, 3 accepted (need a changed source, or not an exposure); one more false rejection fixed. No further review before the session: the real plan and state are checked by the gate itself |

## 9. Public repository

| Item | Status | Note |
|---|---|---|
| History audit before the first push | **PASS** | gitleaks over every commit and the tree: no leaks; no private paths, personal e-mail or tool attribution in any commit or file |
| Author e-mail | **PASS** | History rewritten once to the GitHub no-reply address and re-signed; run records keep their original hashes, mapped in [`evidence/commit-map.json`](../evidence/commit-map.json) |
| Private repository and push | **PASS** | `tranlynhathao/blueforge`, private, created 2026-12-03; only `main` on the remote, no tags, no other branches. Actions on a private repository draw on the account's included minutes |
| Release audit of the remote (refs and reachable history) | **PASS** at `a45b123` | `git ls-remote`: only `main`. gitleaks over every reachable commit: no leaks. `git-ai-trace range`: clean. All commits authored and committed with the no-reply address. 39 of the 70 commits reachable at `5cea8fb` contain files that name the AI tools used (reviewer, session, a removed review file name); the current tree names none; kept as truthful history. Local-only `pre-rewrite-main` and the backup bundle were never pushed |
| Commit signatures | **Not verified by GitHub** (`bad_email`) | Valid signatures by a key whose only user ID is not the committer address. Not used as evidence of authorship either way |
| Public visibility | **BLOCKED** | Needs a separate release audit and the owner's approval |

## 10. Website

| Item | Status | Note |
|---|---|---|
| Build from committed evidence; refuses tampered evidence and broken references | **PASS** at `25571a9` | `blueforge site`, `docs/verification/25571a959144/pytest-unit.txt` (site tests) |
| Accessibility (axe-core, WCAG 2.0/2.1/2.2 A and AA rules) | **PASS** at `a45b123`: 43 pages, light and dark at 1280 px and light at 390 px, 0 violations | `docs/verification/a45b123c3f9e/axe-site.txt` (axe-core 4.14.1, Chromium; automated rules only, not a full manual audit) |
| GitHub Pages publication | **BLOCKED** (prepared) | `.github/workflows/pages.yml`: manual, `main` only, builds from committed evidence. Not enabled: on GitHub Free, Pages needs a public repository, and publishing is the owner's decision ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 9) |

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
