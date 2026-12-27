# BlueForge

[![ci](https://github.com/tranlynhathao/blueforge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tranlynhathao/blueforge/actions/workflows/ci.yml)
**Evidence website:** https://tranlynhathao.github.io/blueforge/

**Deploy a small financial-service workload, restrict its exposure and
identities, verify the security controls by executing them, detect
meaningful security events, and keep reproducible evidence of all of it.**

BlueForge is an infrastructure-security lab built around one synthetic
payments API. Its main software component is a **control verification
runner**: security requirements are written as YAML controls, executed by a
fixed set of reviewed check implementations, and recorded as hashed,
redacted evidence that a report or website can show without re-running
anything.

All data is synthetic. Nothing here is a production system.

## Status: LOCAL VERIFIED — CLOUD NOT TESTED

The project is closed (2026-12-13). Every track except AWS was run and
recorded; the AWS lab was designed and statically checked but never deployed.
The full statement, item by item: [`docs/FINAL_ACCEPTANCE.md`](docs/FINAL_ACCEPTANCE.md).

Each track is a separate claim; results are never combined across them.

| Track | State | Evidence |
|---|---|---|
| Local platform (Docker Compose) | **Verified**: 16 of 16 local controls pass; drills A and B pass; a seeded insecure stack fails the expected controls. First reproduced from a fresh clone of `86b8905`; final regression on `3d9d0c4`, and every push runs the stack with strict verification in CI | `20261211T083950Z-verify-local-b51ccc`, `20261211T084306Z-drill-waf-6bde6d`, `20261211T084326Z-drill-authz-d04254`, `20261202T154221Z-verify-local-fa2ccd` |
| Linux host baseline (Ansible) | **Verified in an Amazon Linux 2023 container**: the unhardened container fails LNX-001 and LNX-002, the first apply changes 16 items, the second none, then both pass (17 file-scope items). Runtime and cloud items need EC2 and are not tested | `20261213T072256Z-verify-linux-lab-9eb01a`, `20261213T072503Z-drill-baseline-be87ea`, `20261213T072912Z-verify-linux-lab-d82a4b`, [`docs/LINUX_BASELINE.md`](docs/LINUX_BASELINE.md) |
| AWS deployment | **Not deployed** (the project was closed without the AWS session). Terraform, 14 AWS controls plus the EC2 host audit (LNX-102), drill C, plan review and post-destroy checks are written. The AWS check logic is unit-tested against stubbed API responses only, which is not cloud evidence. No AWS resource exists; every AWS control is `NOT_TESTED`. The GitHub OIDC token the verifier role will trust was checked against a real token, without any AWS call | [`docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md`](docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md), [`docs/OWNER_ACTIONS.md`](docs/OWNER_ACTIONS.md) |
| CI (GitHub Actions) | **Runs on GitHub**: lint and unit tests, full-history secret scan, the Ansible baseline in an AL2023 container, and the local stack with strict verification, drills and negative tests. Every run, including the failed and cancelled first attempts, is listed with its commit and conclusion | [`evidence/ci-runs.json`](evidence/ci-runs.json) |
| Independent review | Seven review sessions run by an AI model, not by a person, and not a human audit; the last two were short pre-deployment checks. Every High or blocking finding fixed except one closed only after apply (policies rendered at apply time are checked right after apply); open items listed | [`docs/REVIEW_FINDINGS.md`](docs/REVIEW_FINDINGS.md) |
| Evidence website | **Published on GitHub Pages**: https://tranlynhathao.github.io/blueforge/. Built by the `pages` workflow from committed evidence (or locally with `make site`); the build refuses invalid evidence; accessibility checked with axe-core on every page | `blueforge/website/`, `scripts/axe-check.mjs` |
| Another project (PayProof) | **Audited locally, 2026-12-24**: a generated profile of 8 baseline controls ran against PayProof's own Compose stack. The public release failed two (database container hardening, fixable image CVEs); after PayProof's fixes all eight pass. Running PayProof behind BlueForge's edge ([`docs/WORKLOAD_CONTRACT.md`](docs/WORKLOAD_CONTRACT.md)) is not started, so the WAF, logging and detection controls still run only on the sample API | [`docs/AUDIT_ANOTHER_PROJECT.md`](docs/AUDIT_ANOTHER_PROJECT.md), `profiles/payproof/recorded/` |
| Detection on another project (PayProof) | **Measured locally, 2026-12-25**: seven threshold rules on PayProof's audit events. Eight traffic exercises (ordinary use and seven attack patterns, loopback only) raised exactly the expected alerts; PayProof's own 39 attack tests raised three of the seven rules; a two-object access-control check by an external tool raised none. Each rule has recorded events that must fire it and must not, replayed in the unit tests | `profiles/payproof/recorded/20261225T130239Z-exercise-payproof-7c9617`, [`docs/DETECTION_EXERCISES.md`](docs/DETECTION_EXERCISES.md) |

## Where to start

- What was verified and what was not: [`docs/FINAL_ACCEPTANCE.md`](docs/FINAL_ACCEPTANCE.md).
- How the system is built and where its trust boundaries are: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
- One worked example of WAF false-positive tuning: [`docs/WAF_TUNING.md`](docs/WAF_TUNING.md).
- A 10-minute local walkthrough with real commands: [`docs/DEMO.md`](docs/DEMO.md).
- Running the controls on a Compose project of your own: [`docs/AUDIT_ANOTHER_PROJECT.md`](docs/AUDIT_ANOTHER_PROJECT.md).
- Detection rules for that project, measured against attack traffic: [`docs/DETECTION_EXERCISES.md`](docs/DETECTION_EXERCISES.md).
- The evidence itself: https://tranlynhathao.github.io/blueforge/ (or `make site`, then open `site/dist/index.html`); every status links to the run that produced it.

## What runs

```mermaid
flowchart LR
    C["Client"] -- "HTTPS (127.0.0.1:8443)" --> E["Edge<br/>Nginx + ModSecurity<br/>OWASP CRS 4.31 PL2"]
    E -- "app_net (internal)" --> A["sample-api (Go)<br/>authn + object authz"]
    A -- "data_net (internal)" --> D[("PostgreSQL 18<br/>role bf_app")]
    E & A -. "JSON logs, one request ID" .-> L["logs"]
    R["blueforge runner"] -- "probes, scans, drills" --> E
```

Details, trust boundaries and the threat model: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quick start (local)

Requirements: Docker with Compose v2, `uv`, `nmap`, `trivy`, `gitleaks`,
`openssl`. Tested on macOS (Apple Silicon) with OrbStack.

```sh
make up          # generate local secrets in .secrets/, build, start, wait for health
make verify      # run all controls; prints the run ID and the report path
make drills      # WAF and authorization detection drills
make test        # runner unit tests + Go tests
make test-integration   # negative tests: a seeded insecure stack must fail
make site        # evidence website in site/dist/ (fails if any evidence does not verify)
```

Linux baseline in an isolated Amazon Linux 2023 container (needs Ansible
with the collections in `configuration/ansible/requirements.yml`):

```sh
make linux-lab && make baseline-lab && make linux-lab-down
```

Each run writes `runs/<run-id>/` with `run.json` (commit, tool versions),
`results.json`, `manifest.json` (SHA-256 of every evidence file), the
evidence files and `report.html`.

**Commit hashes in older runs.** Before the repository was first pushed, its
history was rewritten once: the author e-mail became a GitHub no-reply address,
the commits were re-signed, and a raw review record was moved out of the
repository. Runs published before that keep the hash they were recorded at.
[`evidence/commit-map.json`](evidence/commit-map.json) maps each old hash to
the new commit and records both tree hashes; for every commit a published run
cites, the trees are identical, so the run was produced from exactly that
source. `make site` and `blueforge check-evidence` verify the map against the
repository.

## Controls

| ID | What is verified, and how |
|---|---|
| NET-001 | Only the edge publishes host ports, on loopback only. Runtime bindings, configured and effective |
| NET-002 | Segmentation: probe containers on each internal network try to reach the API, the database and the Internet; every "unreachable" has a reachable positive control |
| CTR-001 | Non-root, no capabilities, no-new-privileges, read-only root FS (edge: exception EXC-001), resource limits, no sensitive mounts |
| DRF-001 | Running containers match the committed Compose definition (config hashes) |
| SVC-001 | Route allowlist, unused methods rejected, security headers, server-generated request ID that clients cannot override |
| SVC-002 | Authentication and object-level authorization (same 404 for foreign and missing accounts) |
| TLS-001 | Only TLS 1.2/1.3, weakest cipher grade A (nmap `ssl-enum-ciphers`), verified certificate |
| WAF-001 | 16 legitimate requests pass and 11 attacks are blocked, each block tied to its ModSecurity audit record |
| IAM-101 | The database role is attempted against forbidden statements (delete, truncate, DDL, owner change) and must be denied |
| LOG-001 | One request ID finds the edge, WAF and API records |
| LOG-002 | Real tokens and a password canary sent during the check do not appear in the edge, API and database logs written meanwhile |
| DET-001 | DET-APP-001 fires for an enumerating actor and stays silent for a normal one |
| SEC-001 / SEC-002 | Gitleaks over history and working tree; secrets, state and keys are never tracked |
| VUL-001 / VUL-002 | Trivy: no fixable HIGH/CRITICAL in images; no HIGH/CRITICAL misconfiguration in Dockerfiles/Terraform except the two AWS-0104 egress findings accepted as EXC-002 |
| LNX-001 / LNX-002 | Ansible check mode reports no change; a read-only audit of the host (container: file-scope items only) |
| AWS (14 controls, `controls/80-aws.yaml`) | Identity, security groups (ingress and egress scope), instance settings, IAM simulation and DryRun denials, SSM, CloudTrail, CloudWatch delivery, detection drift, external port scan, host audit (LNX-102), Prowler, Terraform drift. **Not tested**: the AWS lab was not deployed |

Statuses are `PASS`, `FAIL`, `ERROR`, `NOT_TESTED` (prerequisite missing,
never counted as a pass) and `NOT_APPLICABLE`. Exit codes: 0 ok, 1 control
failed, 2 check error, 3 invalid spec, 4 evidence integrity failure.

## Results

- **FND-001, closed.** The pinned CRS image carried 9 fixable HIGH CVEs
  (busybox, OpenSSL). Patched at build time; retest shows 0 findings in both
  images. [`docs/FINDINGS.md`](docs/FINDINGS.md)
- **FND-002, closed.** Eleven days after the release, VUL-001 failed on five
  HIGH CVEs in the Go standard library of the sample API. Rebuilt with Go
  1.27.5; 16 of 16 pass again. A clean scan is true for the day it ran.
  [`docs/FINDINGS.md`](docs/FINDINGS.md)
- **FND-003, closed.** On a lab kept for 25 days, TLS-001 failed: the 30-day
  certificate had 5 days left and could only be replaced together with the
  database passwords. `make up` now renews it alone and checks that the edge
  serves it. [`docs/FINDINGS.md`](docs/FINDINGS.md)
- **WAF-TUNE-001.** Paranoia level 2 blocked 5 of 15 legitimate requests, all
  on the free-text transfer memo. A scoped exclusion (7 rules, one argument,
  one endpoint) removed them while all attacks stayed blocked, including the
  same text in a query parameter. [`docs/WAF_TUNING.md`](docs/WAF_TUNING.md)
- **Negative tests.** A seeded insecure Compose fixture (root, privileged,
  added capability, database on the edge network, published database port)
  makes NET-001, NET-002, CTR-001 and DRF-001 fail as expected.
- **OBS-001.** Docker keeps a configured port binding inactive on internal
  networks; NET-001 checks both configured and effective bindings.
- **A second project.** `blueforge init` writes baseline controls for any
  running Compose project. On PayProof they found an unhardened database
  container and 36 fixable HIGH or CRITICAL entries in its two images that
  its own release checks had not covered. [`docs/AUDIT_ANOTHER_PROJECT.md`](docs/AUDIT_ANOTHER_PROJECT.md)
- **Detections that were run against what they describe.** Seven rules for
  PayProof fire on fast and slow object enumeration, password spraying, a
  locked account, token guessing and forged or replayed approvals, and stay
  silent on ordinary use. Two of them exist because PayProof's own attack
  tests raised nothing at the approval step; one careful access-control check
  is still not detected. [`docs/DETECTION_EXERCISES.md`](docs/DETECTION_EXERCISES.md)

## Repository layout

```text
blueforge/          control runner (Python): spec, checks, evidence, drills, reports, website
controls/           control specifications (YAML)
detections/         detection rules; also the source for CloudWatch/EventBridge patterns
edge/               Nginx templates, CRS exclusions, WAF corpus
workloads/          sample API (Go) and database schema
environments/       target environments (local, linux-lab, aws example; seeded insecure fixture)
profiles/           controls for other Compose projects (generated by `blueforge init`)
evidence/           published runs (verified, redacted, tied to a commit)
docs/ runbooks/     architecture, contract, findings, tuning, exceptions, runbooks
infra/ configuration/   Terraform and Ansible (baseline, deploy, audit)
.github/            CI workflows (untrusted PR checks; manual read-only cloud verification)
tests/              runner unit tests, integration and negative tests
```

## Limitations

See also the end of [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

- Single host. Results are local, from a Linux container and from CI; no AWS control has run.
- The WAF corpus is small and hand-written: it shows the pipeline and the tuning method, not resistance to bypasses.
- No load testing.
- No compliance claim. CIS references name the recommendation a control relates to, not a benchmark score.
- Terraform has open LOW/MEDIUM scanner findings, below the VUL-002 threshold and listed in [`docs/FINAL_ACCEPTANCE.md`](docs/FINAL_ACCEPTANCE.md): S3 access logging, CloudTrail to CloudWatch Logs, multi-region trail, VPC flow logs.
- Host egress is open by destination on TCP 443 and 80 (EXC-002).
- The AWS lab certificate comes from a private lab CA and is not publicly trusted.
