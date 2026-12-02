# BlueForge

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

## Status

| Track | State | Evidence |
|---|---|---|
| Local platform (Docker Compose) | **Verified**: 16 of 16 controls and both drills pass, reproduced from a fresh clone of `86b8905` | `evidence/runs/20261202T154221Z-verify-local-fa2ccd` |
| AWS deployment | **Not deployed.** Terraform is written, validated and scanned (`terraform validate`, Trivy) but has never been applied; no AWS resource exists and no cloud claim is made | `infra/terraform/`, `docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md` (pending approval) |
| PayProof integration | **Not started.** The workload contract is defined; BlueForge runs on its own sample API | `docs/WORKLOAD_CONTRACT.md` |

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
```

Each run writes `runs/<run-id>/` with `run.json` (commit, tool versions),
`results.json`, `manifest.json` (SHA-256 of every evidence file), the
evidence files and `report.html`.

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
| LOG-002 | Real tokens and a password canary never appear in any log |
| DET-001 | DET-APP-001 fires for an enumerating actor and stays silent for a normal one |
| SEC-001 / SEC-002 | Gitleaks over history and working tree; secrets, state and keys are never tracked |
| VUL-001 / VUL-002 | Trivy: no fixable HIGH/CRITICAL in images; no HIGH/CRITICAL misconfiguration in Dockerfiles/Terraform |

Statuses are `PASS`, `FAIL`, `ERROR`, `NOT_TESTED` (prerequisite missing,
never counted as a pass) and `NOT_APPLICABLE`. Exit codes: 0 ok, 1 control
failed, 2 check error, 3 invalid spec, 4 evidence integrity failure.

## Results so far

- **FND-001, closed.** The pinned CRS image carried 9 fixable HIGH CVEs
  (busybox, OpenSSL). Patched at build time; retest shows 0 findings in both
  images. [`docs/FINDINGS.md`](docs/FINDINGS.md)
- **WAF-TUNE-001.** Paranoia level 2 blocked 5 of 15 legitimate requests, all
  on the free-text transfer memo. A scoped exclusion (7 rules, one argument,
  one endpoint) removed them while all attacks stayed blocked, including the
  same text in a query parameter. [`docs/WAF_TUNING.md`](docs/WAF_TUNING.md)
- **Negative tests.** A seeded insecure Compose fixture (root, privileged,
  added capability, database on the edge network, published database port)
  makes NET-001, NET-002, CTR-001 and DRF-001 fail as expected.
- **OBS-001.** Docker keeps a configured port binding inactive on internal
  networks; NET-001 checks both configured and effective bindings.

## Repository layout

```text
blueforge/          control runner (Python): spec, checks, evidence, drills, reports
controls/           control specifications (YAML)
detections/         detection rules; also the source for CloudWatch/EventBridge patterns
edge/               Nginx templates, CRS exclusions, WAF corpus
workloads/          sample API (Go) and database schema
environments/       target environments (local; seeded insecure fixture)
evidence/           published runs (verified, redacted, tied to a commit)
docs/ runbooks/     architecture, contract, findings, tuning, exceptions, runbooks
infra/ configuration/   Terraform and Ansible (AWS stage)
tests/              runner unit tests, integration and negative tests
```

## Limitations

See the end of [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). In short:
single host; local results only; the WAF corpus is small and hand-written;
no load testing; no compliance claim (CIS references name the
recommendation area that a control relates to, not a benchmark score).
