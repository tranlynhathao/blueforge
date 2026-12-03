# Independent review findings

## How the reviews were done

Two reviews were run on 2026-12-03, each in a **separate review session run
by an AI model, not by a person**: a different agent, started read-only on
the repository with a written brief and without the development session's
context or notes. It
could read the code and run read-only commands (tests, `blueforge validate`,
`blueforge check-evidence`). It could not change files or reach any cloud
account.

This is **not an independent human security audit**. The reviewer's findings
were checked against the code and against AWS and GitHub documentation before
they were acted on. Where the documentation contradicted a suggestion, the
documentation was followed and the decision is recorded below. The raw review
output is kept privately by the owner.

| Review | Revision reviewed | Scope |
|---|---|---|
| 1 | `92a82fd` (recorded at the time as `7098420`) | Whole repository. Focus: IAM and privilege escalation, OIDC, plan-review enforcement, network exposure, evidence integrity and provenance, secret redaction, detection correctness, CI failure propagation, teardown safety |
| 2 | `d92c3c4` (recorded as `c1c355d`) | Focused re-review of the fixes since review 1: status of each earlier finding, then new problems introduced by the fixes |

Commit hashes are those after the history rewrite described in the README;
[`evidence/commit-map.json`](../evidence/commit-map.json) links them to the hashes that were current during the review.

Status words: **fixed** (code changed, a test covers it), **partly fixed**
(what remains is listed), **accepted** (a written exception in
[EXCEPTIONS.md](EXCEPTIONS.md)), **open** (known, not fixed; listed in
section 3).

## 1. Review 1: findings and handling

| # | Severity | Finding | Handling | Status |
|---|---|---|---|---|
| R1-1 | High | The plan gate approved changes outside the deployment: providers, data sources and IAM policy contents were not checked | Gate checks the provider (one unaliased `hashicorp/aws`, pinned account and region), allowlisted data sources, IAM grants in identity policies, managed policies and instance group attachment (`2d7c6c7`, `37e4791`). Review 2 found remaining gaps, fixed in R2-N1 and R2-N2 | fixed (after R2) |
| R1-2 | High | KMS key policy could block CloudTrail and encrypted SNS delivery | CloudTrail `DescribeKey` in its own statement with only `aws:SourceArn`. EventBridge key grant without the unsupported condition (`ccbe907`). Review 2 added `kms:Decrypt` for the trail (R2-1) | fixed; live delivery NOT_TESTED |
| R1-3 | Medium | Evidence hashes did not cover verdicts; provenance trusted the recorded commit | Every manifest file is hashed, each PASS/FAIL must agree with its observations, index counts, commit and drill status are cross-checked (`296c0ec`, `5cd0c3c`). Run records are still unsigned (section 3) | partly fixed |
| R1-4 | Medium | Drill C race with workload attachment; cleanup not guaranteed | Isolation re-checked just before the change, change inside `try/finally`, bounded cleanup with verification (`a2d9b59`). Review 2: cleanup scoped to the drill's own rule (R2-N6) | fixed |
| R1-5 | Medium | Plan gate accepted values unknown until apply and missing tags | Unknown rule fields rejected, tags checked on create and update, `/0` rejected, egress limited to EXC-002 (`2d7c6c7`, `66d8a19`) | fixed |
| R1-6 | Medium | IAM broader than the lab boundary; denial tests weak; deployer is administrator | Runtime role denied Parameter Store reads (`66d8a19`); verifier KMS and S3 reads scoped to lab resources (`34c88cd`). Deployer `AdministratorAccess` accepted as EXC-003 with a removal plan. Simulations still accept implicit deny (section 3) | partly fixed, EXC-003 |
| R1-7 | Medium | Cloud detection could count another run's event; DET-101 accepted any target or disabled alarm actions | Every stage matched on the run marker and one CloudTrail event ID; DET-101 checks exact targets and enabled actions; alarm aggregation across actors documented (`a2d9b59`, `03f9c62`) | fixed |
| R1-8 | Medium | SSM Docker path could outlive its deadline | Deadline on every path, document execution timeout, cancel on expiry (`6fca8af`) | fixed |
| R1-9 | Medium | Secrets could survive as old object versions in the transfer bucket | No versioning on the transfer bucket; noncurrent versions expire (`6fca8af`, `95cc5b8`) | fixed |
| R1-10 | Medium | AWS evidence could publish public IPs and identifiers | Public IPv4 and IPv6 addresses redacted in AWS runs; drill records only whether the caller IP is approved (`90e83cb`, `658383f`, `0b16d07`) | fixed |
| R1-11 | Medium | CI could pass with a skipped required check | `--strict` for cloud verification and the baseline; Ansible exit codes and host coverage asserted (`33fef09`) | fixed |
| R1-12 | Medium | Teardown could miss a KMS key whose alias was gone | Paginated lookups plus a sweep by `Project=blueforge` tag, KMS state checked (`8a32328`) | fixed |
| R1-13 | Low | Public claims beyond the evidence (VUL-002 wording, LOG-002 "never", untracked PASS claims) | README and LOG-002 narrowed (`031d46a`); command output recorded under `docs/verification/` | fixed |
| R1-14 | Low | Site copied active raw files; repository and CI URLs not validated | Raw files served inertly, repository and Actions run URLs validated (`6a119e0`) | fixed |
| R1-15 | Low | Ansible could harden a non-EC2 host; images reloaded on every deploy | Baseline requires an SSM connection and an EC2 vendor; images loaded only when their IDs change (`76f4e80`) | fixed |

## 2. Review 2: new findings and handling

| # | Severity | Finding | Handling | Status |
|---|---|---|---|---|
| R2-N1 | High | Provider pin checked expressions, not effective values; provider v6 per-resource `region` ignored | Gate reads the caller identity resolved during `terraform plan` and each resource's planned `region`; unknown region fails (`331121f`) | fixed |
| R2-N2 | High | IAM grants carried on `aws_iam_role` (inline, exclusive managed policies, trust) not checked | Roles may not carry `inline_policy` or `managed_policy_arns`; trust only for EC2 or GitHub OIDC with exact audience and a wildcard-free subject (`331121f`) | fixed |
| R2-N3 | Medium | Instance could reference the edge group plus a literal group ID | `security_groups` and `network_interface` rejected; more than one known group in the plan fails (`331121f`). On first apply the group list is unknown until apply, so a literal ID next to the edge reference is not visible in the plan (section 3) | partly fixed |
| R2-N4 | Medium | OIDC claims check builds the expected subject from the token's own IDs | Owner step compares the token's IDs with `terraform.tfvars` before apply (`7db234c`) | fixed (procedure) |
| R2-N5 | Medium | A claims-only run could be shown as cloud verification | Separate run name and artifact; recorded as `oidc-claims` (`7db234c`) | fixed |
| R2-N6 | Medium | Drill C cleanup could revoke someone else's rule | Only rules carrying the run marker are revoked; others are reported and fail an observation; failed CloudTrail calls ignored (`0b16d07`) | fixed |
| R2-L1 | Low | IPv6 with eight separators survived redaction | Pattern widened, test added (`0b16d07`) | fixed |
| R2-L2 | Low | Site rename could merge two raw files | Build refuses the collision (`0b16d07`) | fixed |
| R2-L3 | Low | Staged image tarballs could remain after a failed deploy | Staging directory always removed (`0b16d07`) | fixed |
| R2-1 | (earlier High, partial) | CloudTrail needs `kms:Decrypt` when the trail bucket uses an S3 Bucket Key | Added in the documented form (`bf33235`) | fixed; EXC-004 |
| R2-2 | (unverified) | `aws:SourceArn` on the SNS topic policy for EventBridge may drop alerts | AWS documents the statement without a condition; the earlier edition of the guide says conditions cannot be used. Condition removed (`bf33235`); drill C checks real delivery | accepted, EXC-004 |

A separate automated check of the commits after review 2 found that the
commit-map check had been inserted so that it nested the drill status
comparison and stopped it from running. Fixed with a tamper test (`5cd0c3c`).

## 3. Open after both reviews

- Run records (`run.json`, `results.json`, `drill.json`) are hash-checked for consistency but not signed by a trusted runner identity; anyone who can commit can produce a consistent forged run. Provenance rests on the git history.
- IAM simulations (IAM-201/202) accept an implicit deny and do not supply condition context.
- DET-101 compares alert destinations by ARN suffix, not by full ARN.
- The SSM path stages raw command output in the transfer bucket before redaction (encrypted, lab-only bucket, lifecycle expiry).
- A hard stop of the process during drill C can leave the drill rule; NET-101 then fails until it is removed.
- Teardown has no fallback to recorded resource IDs for a key that has lost both alias and tag.
- The instance group list on first apply (R2-N3) and Ansible's selection of a stale EC2 instance over SSM are not detectable before apply.

None of these is verified against AWS yet, because nothing has been deployed.
