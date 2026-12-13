# Final acceptance

**Final status: LOCAL VERIFIED — CLOUD NOT TESTED.** The project was closed on
2026-12-13. The local platform, the Linux baseline in a container, the
detection drills, the evidence chain and CI are verified by recorded runs. The
AWS lab was designed, statically checked and prepared for a reviewed
deployment, but it was **not deployed**: no AWS resource was ever created, no
cost was incurred, and every cloud control is `NOT_TESTED`.

Statuses:
- **PASS**: verified by a committed run or by recorded command output.
- **FAIL**: verified and not met.
- **PARTIAL**: part verified; the rest is stated.
- **BLOCKED**: waits on an owner decision or approval.
- **NOT_TESTED**: built, never executed against its target.

Sections are separate claims and are never combined into one score. A PASS
holds for the commit named with it. The final runs were recorded at `3d9d0c4`
from a clean working tree. Command output (tests, linters, scanners, the site
build) for that commit is in
[`docs/verification/3d9d0c45fc58/`](verification/3d9d0c45fc58/SUMMARY.txt),
recorded by `scripts/record-verification.sh`; earlier records
([`a45b123c3f9e`](verification/a45b123c3f9e/SUMMARY.txt),
[`25571a959144`](verification/25571a959144/SUMMARY.txt)) are kept. Later
commits change only documentation and the published evidence.

## Control counts

33 controls are defined (`uv run blueforge validate`). Each names the
environments it applies to:

| Applies to | Controls |
|---|---|
| local only | 10 |
| local and AWS | 6: NET-002, CTR-001, SVC-001, SVC-002, TLS-001, WAF-001 |
| Linux lab only | 1: LNX-002 |
| Linux lab and AWS | 1: LNX-001 |
| AWS only | 15: IAM-201–204, NET-101, NET-103, NET-111, HST-101, SSM-001, LOG-101, LOG-102, DET-101, DRF-101, VUL-101, LNX-102 |

- **Local:** 16 controls in scope (10 + 6). A local run reports the other 17
  as `NOT_APPLICABLE` (15 AWS-only, LNX-001, LNX-002); that is 33 − 16, not "17
  AWS controls".
- **Linux lab:** 2 controls in scope (LNX-001, LNX-002).
- **AWS:** 22 controls in scope (15 + 6 + 1). All 22 are `NOT_TESTED` on AWS,
  including the 7 that pass in another environment: a local or container
  result is not evidence about EC2.

## 1. Local (Docker Compose stack)

| Item | Status | Evidence |
|---|---|---|
| Local controls (16 defined for `local`) | **PASS** 16 of 16 at `3d9d0c4` | `20261211T083950Z-verify-local-b51ccc` |
| Reproduction from a fresh clone | **PASS** on `86b8905`; later commits not re-cloned | `20261202T154221Z-verify-local-fa2ccd` |
| Negative tests (a seeded insecure stack must fail NET-001, NET-002, CTR-001, DRF-001) | **PASS** at `3d9d0c4`: 2 of 2 | `docs/verification/3d9d0c45fc58/pytest-integration.txt` |
| WAF tuning at paranoia level 2 | **PASS**: 5 false positives → 0, attacks still blocked | `…e925ec` → `…b0449f`, [WAF_TUNING.md](WAF_TUNING.md) |
| FND-001 (fixable HIGH CVEs in the edge image, found by Trivy, fixed by package upgrades at build time) | **PASS** closed by retest | `…22c14d` → `…3a4f91`, [FINDINGS.md](FINDINGS.md) |
| Unit tests (runner, AWS logic on stubbed responses, plan gate, site, evidence tamper) | **PASS** at `3d9d0c4`: 263 tests | `docs/verification/3d9d0c45fc58/pytest-unit.txt` |
| Go tests (sample API) | **PASS** at `3d9d0c4` | `docs/verification/3d9d0c45fc58/go-test.txt` |
| Evidence tampering is detected | **PASS** on 2026-12-11: one byte changed in a copy of a published evidence file gave 3 integrity problems in `check-evidence`, and the site build refused it. Unit tests cover the same cases | `tests/unit/test_website.py`, `tests/unit/test_evidence_and_runner.py` |

## 2. Host (Linux baseline)

| Item | Status | Evidence |
|---|---|---|
| Ansible baseline in an AL2023 container | **PASS** at `3d9d0c4` for the 17 file-scope items: the unhardened container fails LNX-001 and LNX-002 (10 of 17 items), the hardened one passes both. The 9 runtime and cloud items need EC2 | `20261213T072256Z-verify-linux-lab-9eb01a` → `20261213T072912Z-verify-linux-lab-d82a4b`, [LINUX_BASELINE.md](LINUX_BASELINE.md) |
| Baseline idempotency | **PASS** at `3d9d0c4`: 16 changed, then 0 | `20261213T072503Z-drill-baseline-be87ea` |
| ansible-lint, production profile | **PASS** at `3d9d0c4`: 0 failures, 0 warnings | `docs/verification/3d9d0c45fc58/ansible-lint.txt` |
| Deploy play checks its target before copying secrets; staged tarballs removed on failure | **PASS** (static test); **NOT_TESTED** on EC2 | `tests/unit/test_ansible_static.py` |
| EC2 host audit (LNX-102), systemd, firewall, kernel and EC2 controls | **NOT_TESTED** | The container cannot verify these; they need the EC2 instance |

## 3. AWS

**Not deployed.** The owner closed the project without the AWS session on
2026-12-13. No AWS resource exists and no cost was incurred. Unit tests of the
AWS logic use stubbed API responses: they show how a check decides and are not
cloud evidence.

| Item | Status | Note |
|---|---|---|
| AWS CLI and Session Manager plugin on the operator machine | **PASS** | `aws-cli/2.43.2`; `session-manager-plugin 1.2.896.0` (checked 2026-12-03) |
| Operator identity, budget, approved CIDR, alert e-mail | **Not done** | The `aws login` session had expired and the deployment was cancelled before these were set; [OWNER_ACTIONS.md](OWNER_ACTIONS.md) steps 3–5 |
| Cost plan | **PASS** (document) | One session of at most 8 hours, destroyed the same day; upper bound ≈ $1.35 (≈ $1.49 with 10% VAT). [CLOUD_COST_AND_DEPLOYMENT_PLAN.md](CLOUD_COST_AND_DEPLOYMENT_PLAN.md) |
| Terraform static checks | **PASS** at `3d9d0c4` | `docs/verification/3d9d0c45fc58/terraform-validate.txt`, `trivy-terraform.txt`. Trivy: two CRITICAL AWS-0104 accepted as EXC-002; open LOW/MEDIUM listed there |
| Plan review gate | **PASS** on synthetic plans (unit tests, modelled on the provider schema); **NOT_TESTED** on a real plan | `blueforge plan-review --plan`; also checks the Terraform source |
| Policies as applied | **NOT_TESTED** | `blueforge plan-review --state` would run right after apply |
| Provisioning (`terraform apply`) | **NOT_TESTED** | Never run |
| Network: security groups, external scan, instance settings (NET-101, NET-103, NET-111, HST-101) | **NOT_TESTED** | |
| SSM (SSM-001), TLS and WAF on EC2 | **NOT_TESTED** | Private lab CA; never described as publicly trusted |
| Terraform drift (DRF-101) | **NOT_TESTED** | |

## 4. IAM and OIDC

| Item | Status | Note |
|---|---|---|
| Three separate identities (non-root operator, EC2 runtime role, read-only CI verifier) | **PASS** (design, Terraform validated) | `infra/terraform/iam.tf` |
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
| Drill A: WAF block → audit record → DET-WAF-001; blocked requests never reach the API | **PASS** at `3d9d0c4`; send → audit record 3.57–3.62 s (local, 0.5 s log polling; 303–312 ms at `25571a9`, so the number varies between runs) | `20261211T084306Z-drill-waf-6bde6d`, `20261203T050907Z-drill-waf-4ba1fe` |
| Drill B: authorization-denial burst → DET-APP-001 → token revoked → restored | **PASS** at `3d9d0c4`; first request → alert 0.53 s (local) | `20261211T084326Z-drill-authz-d04254` |
| Drill C: canary security-group change → CloudTrail → EventBridge → SNS | **NOT_TESTED** | A match is not a notification: delivery counts only when the SNS→SQS message arrives, e-mail only when the owner confirms it |
| CloudTrail and CloudWatch delivery, alert destinations (LOG-101, LOG-102, DET-101) | **NOT_TESTED** | |
| Runbooks RB-001, RB-002 | **PASS** (exercised by drills A and B, local) | `runbooks/` |
| Runbook RB-003 (security-group change) | **NOT_TESTED** | Needs drill C |

## 6. Vulnerability assessment

| Item | Status | Evidence |
|---|---|---|
| Image and configuration scans (VUL-001, VUL-002) | **PASS** at `3d9d0c4`, VUL-002 with the two AWS-0104 findings under EXC-002 | `20261211T083950Z-verify-local-b51ccc` |
| Secrets (SEC-001 history, SEC-002 tracked files, LOG-002 log canary) | **PASS** at `3d9d0c4` | same run |
| Prowler against the AWS account (VUL-101) | **NOT_TESTED** | Image `prowlercloud/prowler:5.53.0` pinned by digest; never run |

## 7. CI

| Item | Status | Note |
|---|---|---|
| Workflows lint clean | **PASS** at `3d9d0c4`: actionlint 0 errors, zizmor 0 findings (2 documented ignores: repository secrets in the manual cloud workflow, no environments available) | `docs/verification/3d9d0c45fc58/actionlint.txt`, `zizmor.txt`. Lint is not a CI pass |
| CI run on GitHub | **PASS** at `3d9d0c4` ([run 48717445213](https://github.com/tranlynhathao/blueforge/actions/runs/48717445213)) and at the closing commit `5460d24` ([run 49083074041](https://github.com/tranlynhathao/blueforge/actions/runs/49083074041)): all four jobs (lint and unit tests, full-history gitleaks, Ansible baseline in AL2023, local stack with strict verification, drills and negative tests) | Every run of the `ci` and `cloud-verify` workflows up to the closing commit `5460d24` (18), including the failures at `57686a3`, `b6dd931` and `a4a1cf8` (a Galaxy download timeout), the two cancellations and the runs on the two Dependabot pull requests, is in [`evidence/ci-runs.json`](../evidence/ci-runs.json). GitHub's own Dependabot update jobs are not listed |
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
| Review 7 (final pre-deployment, `0ad231c`) findings handled | **PASS**: no false rejection of the real configuration; 2 gate gaps fixed with tests in `74ec1b6`, 3 accepted (need a changed source, or not an exposure); one more false rejection fixed |

## 9. Public repository

| Item | Status | Note |
|---|---|---|
| History audit before the first push | **PASS** | gitleaks over every commit and the tree: no leaks; no private paths, personal e-mail or tool attribution in any commit or file |
| Author e-mail | **PASS** | History rewritten once to the GitHub no-reply address and re-signed; run records keep their original hashes, mapped in [`evidence/commit-map.json`](../evidence/commit-map.json) |
| Private repository and push | **PASS** | `tranlynhathao/blueforge`, private; `main` and no tags. Dependabot opened two version-bump pull requests on 2026-12-10 (#1 `astral-sh/setup-uv` 10.4.1 → 10.4.2, #2 `boto3` 1.44.17 → 1.44.19) with their branches; left open and unmerged at closure |
| Release audit before closure | **PASS** on 2026-12-13 | Full-history gitleaks in CI; tracked files and the new evidence searched for personal e-mail addresses, local paths, account IDs, access keys and private keys: only documented test fixtures (AWS's example key, a fake key in a unit test). Older commits (39 of the 70 reachable at `5cea8fb`) contain files that name the AI tools used; the current tree names none; kept as truthful history |
| Commit signatures | **Not verified by GitHub** (`bad_email`) | Valid signatures by a key whose only user ID is not the committer address. Not used as evidence of authorship either way |
| Public visibility | **PASS** on 2026-12-13 | Made public with the owner's approval, after a last check of every remote ref and its history (gitleaks), the live CI artifacts and the cloud-verify log (no tokens, keys, personal data or local paths) and the built site. No history rewrite |

## 10. Website

| Item | Status | Note |
|---|---|---|
| Build from committed evidence; refuses tampered evidence and broken references | **PASS** at `3d9d0c4` (43 pages), and with the final runs published (49 pages) | `docs/verification/3d9d0c45fc58/site-build.txt`; CI builds it on every push |
| Accessibility (axe-core, WCAG 2.0/2.1/2.2 A and AA rules) | **PASS** on the final site (49 pages, 2026-12-13): light and dark at 1280 px and light at 390 px, 0 violations | `docs/verification/closure-2026-12-13/axe-site.txt` (axe-core 4.14.1, Chromium; automated rules only, not a full manual audit). Earlier: `docs/verification/a45b123c3f9e/axe-site.txt` |
| GitHub Pages publication | **PASS** on 2026-12-13 | https://tranlynhathao.github.io/blueforge/, first deployed from `5460d24` by [run 49084738032](https://github.com/tranlynhathao/blueforge/actions/runs/49084738032) (`pages.yml`: manual, `main` only, builds from committed evidence). Checked without login: all 49 pages, the stylesheet, the navigation links and the evidence files return 200; desktop and 390 px layouts render |

## 11. Demo

| Item | Status | Note |
|---|---|---|
| Demo script | **PASS**: every local step run on 2026-12-11 at `3d9d0c4` | [DEMO.md](DEMO.md) |
| Recording | **Not produced** (not required by the owner) | No footage exists and none will be simulated |

## 12. Operational cleanup

| Item | Status | Note |
|---|---|---|
| Exceptions with owner and review date | **PASS** (documented) | EXC-001 to EXC-004 in [EXCEPTIONS.md](EXCEPTIONS.md) |
| AWS teardown and cost check | **Not applicable** | Nothing was deployed. The teardown procedure is documented in [CLOUD_COST_AND_DEPLOYMENT_PLAN.md](CLOUD_COST_AND_DEPLOYMENT_PLAN.md) section 7 |
| Local containers | **Stopped** after the final runs | `docker compose stop` (volume kept); the Linux lab container removed |

## Not claimed

- Any AWS result: no deployment, IAM, SSM, CloudTrail, CloudWatch, EventBridge or Prowler run on a real cloud account.
- Production security experience.
- PCI DSS, ISO 27001 or CIS certification or compliance.
- Public trusted HTTPS for the lab.
- Discovery of the CVEs fixed in FND-001: they are published CVEs found by Trivy and fixed by package upgrades.
- Manual authorship from signed commits: a signature shows which key made a commit, not who wrote it.
