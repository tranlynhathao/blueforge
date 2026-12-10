# Independent review findings

## How the reviews were done

Five reviews were run on 2026-12-03, each in a **separate review session run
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
| 3 | `5cea8fb` | Final re-review of the release candidate: plan gate, IAM trust and permissions (including the new OIDC claim conditions), KMS and SNS policies, evidence integrity and tamper tests, CI permissions, redaction, cleanup safety; every earlier Medium and Low finding classified as fixed, accepted, deferred or unresolved |
| 4 | `a3d313e` | Focused re-review of the fixes for review 3 |
| 5 | `b6dd931` | Focused re-review of the fixes for review 4 |
| 6 | `0c59b33` | Short pre-deployment check of the fixes for review 5, limited to deployment blockers: silent bypass of the plan or state gate, false rejection of the real configuration, redaction regressions |
| 7 | `0ad231c` | Final pre-deployment verification of the gate changes since review 6 (`0c59b33..0ad231c`), limited to deployment blockers; no further review is planned before the AWS session |

Reviews 3 to 7 each ran on a separate clone checked out at the named commit,
so later commits could not change what was reviewed. Commit hashes of reviews
1 and 2 are those after the history rewrite described in the README;
[`evidence/commit-map.json`](../evidence/commit-map.json) links them to the hashes that were current during the review.

Status words: **fixed** (code changed, a test covers it unless noted), **partly fixed**
(what remains is listed), **accepted** (a written exception in
[EXCEPTIONS.md](EXCEPTIONS.md) or a stated residual risk), **deferred**
or **open** (known, not fixed; listed in section 8).

## 1. Review 1: findings and handling

| # | Severity | Finding | Handling | Status |
|---|---|---|---|---|
| R1-1 | High | The plan gate approved changes outside the deployment: providers, data sources and IAM policy contents were not checked | Gate checks the provider (one unaliased `hashicorp/aws`, pinned account and region), allowlisted data sources, IAM grants in identity policies, managed policies and instance group attachment (`2d7c6c7`, `37e4791`). Review 2 found remaining gaps, fixed in R2-N1 and R2-N2 | fixed (after R2) |
| R1-2 | High | KMS key policy could block CloudTrail and encrypted SNS delivery | CloudTrail `DescribeKey` in its own statement with only `aws:SourceArn`. EventBridge key grant without the unsupported condition (`ccbe907`). Review 2 added `kms:Decrypt` for the trail (R2-1) | fixed; live delivery NOT_TESTED |
| R1-3 | Medium | Evidence hashes did not cover verdicts; provenance trusted the recorded commit | Every manifest file is hashed, each PASS/FAIL must agree with its observations, index counts, commit and drill status are cross-checked (`296c0ec`, `5cd0c3c`). Run records are still unsigned (section 8) | partly fixed |
| R1-4 | Medium | Drill C race with workload attachment; cleanup not guaranteed | Isolation re-checked just before the change, change inside `try/finally`, bounded cleanup with verification (`a2d9b59`). Review 2: cleanup scoped to the drill's own rule (R2-N6). Review 3: the window between the last isolation check and the change remains (section 8) | partly fixed |
| R1-5 | Medium | Plan gate accepted values unknown until apply and missing tags | Unknown rule fields rejected, tags checked on create and update, `/0` rejected, egress limited to EXC-002 (`2d7c6c7`, `66d8a19`). Review 3: inline group rules unknown until apply were not checked; now rejected (`8523afc`) | fixed (after R3) |
| R1-6 | Medium | IAM broader than the lab boundary; denial tests weak; deployer is administrator | Runtime role denied Parameter Store reads (`66d8a19`); verifier KMS and S3 reads scoped to lab resources (`34c88cd`). Deployer `AdministratorAccess` accepted as EXC-003 with a removal plan. Simulations still accept implicit deny (section 8) | partly fixed, EXC-003 |
| R1-7 | Medium | Cloud detection could count another run's event; DET-101 accepted any target or disabled alarm actions | Every stage matched on the run marker and one CloudTrail event ID; DET-101 checks enabled actions; alarm aggregation across actors documented (`a2d9b59`, `03f9c62`). Review 3: destinations were still compared by ARN suffix and extra targets passed; now full ARNs in the approved account and region, exactly the two lab targets (`16e4325`) | fixed (after R3) |
| R1-8 | Medium | SSM Docker path could outlive its deadline | Deadline on every path, document execution timeout, cancel on expiry (`6fca8af`) | fixed |
| R1-9 | Medium | Secrets could survive as old object versions in the transfer bucket | No versioning on the transfer bucket; noncurrent versions expire (`6fca8af`, `95cc5b8`) | fixed |
| R1-10 | Medium | AWS evidence could publish public IPs and identifiers | Public IPv4 and IPv6 addresses redacted in AWS runs; drill records only whether the caller IP is approved (`90e83cb`, `658383f`, `0b16d07`). Review 3: mixed-notation IPv6, JSON spellings of temporary credentials and role-session names survived; now redacted or not recorded (`16e4325`) | fixed (after R3) |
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
| R2-N3 | Medium | Instance could reference the edge group plus a literal group ID | `security_groups` and `network_interface` rejected; more than one known group in the plan fails (`331121f`). On first apply the group list is unknown until apply, so a literal ID next to the edge reference is not visible in the plan (section 8) | partly fixed |
| R2-N4 | Medium | OIDC claims check builds the expected subject from the token's own IDs | Owner step compares the token's IDs with `terraform.tfvars` before apply (`7db234c`) | fixed (procedure) |
| R2-N5 | Medium | A claims-only run could be shown as cloud verification | Separate run name and artifact; recorded as `oidc-claims` (`7db234c`) | fixed |
| R2-N6 | Medium | Drill C cleanup could revoke someone else's rule | Only rules carrying the run marker are revoked; others are reported and fail an observation; failed CloudTrail calls ignored (`0b16d07`) | fixed |
| R2-L1 | Low | IPv6 with eight separators survived redaction | Pattern widened, test added (`0b16d07`) | fixed |
| R2-L2 | Low | Site rename could merge two raw files | Build refuses the collision (`0b16d07`) | fixed |
| R2-L3 | Low | Staged image tarballs could remain after a failed deploy | First fix removed them only on a later run (`0b16d07`); review 3 showed a failing run still skipped it. Now in an Ansible `always` section (`16e4325`) | fixed (after R3) |
| R2-1 | (earlier High, partial) | CloudTrail needs `kms:Decrypt` when the trail bucket uses an S3 Bucket Key | Added in the documented form (`bf33235`) | fixed; EXC-004 |
| R2-2 | (unverified) | `aws:SourceArn` on the SNS topic policy for EventBridge may drop alerts | AWS documents the statement without a condition; the earlier edition of the guide says conditions cannot be used. Condition removed (`bf33235`); drill C checks real delivery | accepted, EXC-004 |

A separate automated check of the commits after review 2 found that the
commit-map check had been inserted so that it nested the drill status
comparison and stopped it from running. Fixed with a tamper test (`5cd0c3c`).

## 3. Review 3: new findings and handling

Review 3 also classified every earlier Medium and Low finding. It agreed with
the recorded status except for R1-4, R1-5, R1-7, R1-10 and R2-L3, which it
found unresolved or only partly fixed; their rows above show the follow-up.

| # | Severity | Finding | Handling | Status |
|---|---|---|---|---|
| R3-H1 | High | Plan gate could approve a different OIDC identity or a broader role: extra claim conditions optional and never compared with `github-oidc.json`; identity-policy resource scope and partial action wildcards unchecked | Policy documents rendered during plan are checked as JSON; the OIDC trust must equal the seven values from `github-oidc.json`; the OIDC provider ARN is built from the account so the trust is known at plan time; any wildcard in an action fails; `Resource "*"` only for Describe/List reads (`8523afc`) | fixed (after R4) |
| R3-H2 | High | Plan gate did not check resource-policy principals or the instance profile: cross-account key access or an existing administrator profile would pass | Rendered key and resource policies may name only allowlisted service principals and the account's own root; an unrendered account or federated principal fails closed; every policy argument must come from a policy document; the instance must use the runtime profile, whose role must be the runtime role (`8523afc`) | fixed (after R4) |
| R3-M1 | Medium | Ingress rule's target group not checked; a multi-region trail passed the region rule | Rules only on the edge group; trail must be single-region (`8523afc`) | fixed (after R4) |
| R3-M2 | Medium | `drill.json` (shown by the site, not in the manifest) could change status or scenario unnoticed | Must agree with `results.json` and `run.json`; index scenario cross-checked; tamper tests (`16e4325`) | fixed |
| R3-M3 | Medium | DET-101 accepted extra rule targets | Exactly the two lab targets, full ARNs (`16e4325`) | fixed (after R4) |
| R3-M4 | Medium | Drill C deleted unrelated alerts from its queue | Only the drill's own alert is deleted (`16e4325`); no stub test of the polling loop | fixed (after R4) |
| R3-M5 | Medium | `deploy.yml` trusted the inventory label before copying secrets | Same connection, vendor, OS and architecture assertions as the baseline before any copy; static test (`16e4325`) | fixed; residual accepted (R4) |
| R3-L1 | Low | EXC-004 omitted the unconditioned EventBridge key grant; acceptance table described the obsolete OIDC set-up | EXC-004 lists all three grants; documents updated (`16e4325`, this change) | fixed |
| R3-L2 | Low | A lab-created OIDC provider could survive a green `aws-leftovers` | A provider tagged `Project=blueforge` blocks; an untagged one is listed and kept (`16e4325`) | fixed; residual accepted (R4) |

Review 4 rated most of these fixes partial; the status column shows the
result after its follow-up (section 4).

An automated security check of `8523afc` then found that, on an update plan,
`prior_state` can hold the previous apply's rendering of a policy document
that Terraform re-reads at apply time. Such documents now get the
configuration check instead (`a3d313e`), with a test.

## 4. Review 4: status of the review 3 fixes, new findings and handling

Review 4 rated 3 review-3 items fixed and 9 partly fixed. It found 1 High,
2 Medium and 2 Low new issues. It also found that the plan gate would have
rejected the real first plan: the AWS provider reports a new security group's
inline rules as unknown even when none are configured. The provider schema
(`ingress`, `egress`: optional and computed) confirmed it. All fixes below are
in `d034202` and `b6dd931`, each with a test that fails without it.

| Item | Review 4 | Handling | Status |
|---|---|---|---|
| R3-H1 | partly fixed: ARN patterns such as `arn:aws:s3:::*` passed; role trust used the resource-policy principal list | Identity-policy resources must name this account or a lab bucket, and a wildcard may only follow a lab name and a separator (`blueforge-*`); role trust accepts only EC2 (`sts:AssumeRole`) or the GitHub OIDC identity | fixed |
| R3-H2 | partly fixed: references matched by prefix (`aws_iam_role.runtime2`); inline `aws_s3_bucket.policy` unchecked | References must name the exact resource; the bucket's inline `policy` is checked like the others | fixed |
| R3-M1 | partly fixed: same prefix matching for the rule's group | Exact references | fixed |
| R3-M3 | partly fixed: OK and insufficient-data alarm actions, and dead-letter queues on targets, unchecked | Both checked | fixed |
| R3-M4 | partly fixed: an alert for a failed call carrying the run marker could be counted and deleted; no test | Alerts for calls with an `errorCode` are neither counted nor deleted; a full stubbed drill test covers the queue | fixed |
| R3-M5 | fixed; another EC2 instance with matching facts would still pass | The SSM target is the instance ID from the Terraform output | accepted (residual) |
| R3-L2 | partly fixed: a lab provider whose tag was removed counts as pre-existing | Indistinguishable from a provider that predates the lab; it is listed (not blocking) and CloudTrail shows who created it | accepted (residual) |
| R1-10 | partly fixed: mixed IPv6 before a full stop, quoted or JSON-escaped credential fields, session names in error text | All three redacted (`d034202`). A first attempt to stop a checksum field named like a key from being altered also stopped prefixed names such as `TF_VAR_aws_secret_access_key` from matching; an automated check of that commit caught it and the broad match was restored (`b6dd931`). Over-redaction is accepted: it fails safe | fixed |
| R2-L3 | partly fixed: tarballs stay if the host becomes unreachable | They stay on the instance's encrypted volume until teardown destroys it | accepted (residual) |
| R4-H1 | **High**: policy documents rendered only at apply time are checked from the configuration, which omits `dynamic` blocks and cannot tell `replace(doc.json, ...)` from `doc.json` | Before apply: the Terraform source is checked (no `dynamic` block, every policy argument a plain document reference). Right after apply: `plan-review --state` checks every policy as AWS received it, and the lab is destroyed if it fails ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 7) | partly fixed: a policy wrong in this way would be live from apply until the state check |
| R4-M1 | Medium: an approved service with `aws:SourceAccount` / `aws:SourceArn` naming another account passed | Source conditions on service grants must name this account | fixed |
| R4-M1b | Medium: the configuration check accepts any service identifier built from `var.region` | Covered by the post-apply state check | partly fixed (as R4-H1) |
| R4-M2 | Medium: redaction gaps and a false positive | Gaps fixed, see R1-10; the false positive is accepted (over-redaction fails safe) | fixed; false positive accepted |
| R4-L1 | Low: a malformed `drill.json` stopped the evidence check | Reported as a problem; the check continues | fixed |
| R4-L2 | Low: OIDC provider tags read from the first page only | All pages read | fixed |
| Plan | The gate rejected the real first plan (computed inline rules) | Unknown inline rules pass only when none are configured; configured inline rules always fail; the test plan now models the provider's real output | fixed; a real plan is still untested |

## 5. Review 5: status of the review 4 fixes, new findings and handling

Review 5 rated 10 of the review-4 items fixed and 4 partly fixed, and found
2 High, 2 Medium and 2 Low issues in the new checks. It also checked every
real policy document and resource ARN in `infra/terraform` against the new
rules and found no false rejection. Fixes are in `0c59b33`, each with a test
that fails without it; review 6 checked them.

| # | Severity | Finding | Handling | Status |
|---|---|---|---|---|
| R5-H1 | High | The source scan read only assignments at the start of a line, ignored `*.tf.json`, and did not tie its verdict to the plan: a plan from another source tree got this checkout's verdict | Policy arguments found anywhere on a line; `#`, `//` and `/* */` comments ignored; `*.tf.json` refused; the plan's resource addresses must equal the source's | fixed |
| R5-H2 | High | The owner guide at `b6dd931` went from apply straight to deployment, without the state check | The step was in the working tree, not yet committed; committed with this page ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 7) | fixed |
| R5-M1 | Medium | The state check skipped a missing required policy and did not check resource types or managed-policy attachments | All three checked | fixed |
| R5-M2 | Medium | The account was matched as text anywhere in an ARN; a negated source condition naming the account passed | The ARN's account field is compared; `Not` and `IfExists` operators on source keys fail. An exact ARN of another resource in the lab account still passes: the account holds only the lab | fixed; residual accepted |
| R5-L1 | Low | A trailing `//` comment failed the scan; policy-like text in a block comment was flagged | Comments stripped first. Policy-like text inside a heredoc still fails, which fails closed | fixed; heredoc case accepted |
| R5-L2 | Low | The session pattern took a sentence-final full stop; a JSON-escaped slash in a key was not redacted | Both fixed | fixed |
| Partial | — | Identity-policy scope, source conditions, apply-time documents, escaped credentials | Covered by R5-H1, R5-M2 and R5-L2; apply-time documents remain checked after apply (R4-H1) | see R4-H1 |

The CI run on `b6dd931` failed: the history secret scan reported a made-up
44-character test value committed in `d034202` (and removed in `b6dd931`),
and the Ansible lint job timed out downloading a collection. The value is not
a credential. Rather than rewrite pushed history, `.gitleaksignore` exempts
that one finding by commit, file, rule and line.

## 6. Review 6: pre-deployment check and handling

Review 6 was the last review before the single AWS session, limited to what
would block a safe deployment. It found 4 blocking and 1 non-blocking issue.
Fixes are in `e886901`, each with a test that fails on the
previous gate (15 of the 17 new test cases; the other 2 are the passing
controls).

| # | Severity | Finding | Handling | Status |
|---|---|---|---|---|
| R6-B1 | Blocking | A policy document rendered only at apply time had resource ARNs and source-condition values that are references, not constants; the gate skipped them, so a reference to something outside the lab could reach apply. A plan from other code with the same addresses got the checkout's verdict | References in such documents must name this configuration's own resources, `var.account_id`, `var.region` or the locals `name`, `account_id`, `partition`, whose definitions the source check pins. `plan-review --plan` fails when `infra/terraform` or `detections` has uncommitted changes and prints the commit the approval names | fixed; residual below |
| R6-B2 | Blocking | `ForAllValues:StringEquals` on `aws:SourceAccount` passed; AWS evaluates it as true when the request has no such key | Source keys accept only `StringEquals`, `StringLike`, `ArnEquals`, `ArnLike`, in rendered and unrendered documents | fixed |
| R6-B3 | Blocking | The state check after apply checked policies only: it passed public SSH ingress, `AdministratorAccess` in a role's `managed_policy_arns`, and a missing policy resource | It also checks every ingress and egress rule (separate and inline), the default and canary groups, the instance (type, IMDSv2, no key pair, only the edge group), role managed-policy ARNs, and that the state's resource addresses equal the source's | fixed |
| R6-B4 | Blocking | The SNS topic's own `policy` attribute can hold the AWS default policy (every principal, limited by `AWS:SourceOwner`) read at creation, before the topic-policy resource replaces it: the state check would reject a correct lab and force a destroy | A topic, queue or bucket that has its own policy resource is checked through that resource, which is the policy AWS holds; without one, its attribute is still checked | fixed; real state unverified until apply |
| R6-N1 | Non-blocking | An STS session name made only of full stops survives redaction | Accepted: such a name is not a credential and is not used by this lab | accepted |

## 7. Review 7: final pre-deployment verification and handling

Review 7 confirmed that the real configuration is not wrongly rejected: all
nine policy documents, the pinned locals, and the state shapes the pinned
provider records (empty or mirrored edge rules, the runtime SSM attachment,
the separate SNS, SQS and trail-bucket policies). It reported five
"blocking" items. Two were fixed; three need a changed Terraform source or
are not an exposure, and are accepted. A false rejection found while
waiting for the review is fixed too. Fixes are in the commit after
`0ad231c`, with tests.

| # | Finding | Handling | Status |
|---|---|---|---|
| R7-1 | A managed-policy attachment was checked for the policy, not the role: `AmazonSSMManagedInstanceCore` on the verifier role passed; the state check did not check the instance profile | The attachment's role must be the runtime role (configuration and state); the applied instance must use the runtime profile | fixed |
| R7-2 | `--state` accepted a `0.0.0.0/0` rule when the environment file listed it; the plan path refused it | The state check refuses a world-open approved CIDR too | fixed |
| R7-3 | A deferred resource or `aws:SourceArn` list mixing a lab reference with a literal foreign ARN passes before apply: the plan shows references, not template text | Needs a changed source. The state check renders and rejects it after apply (destroy on failure), as R4-H1 | accepted |
| R7-4 | `ForAllValues:StringEquals` on `aws:SourceAccount` passes when the principal is this account's root | The principal is already this account; the condition limits nothing that matters | accepted (not an exposure) |
| R7-5 | A saved plan from another revision with the same addresses gets the clean checkout's verdict | Same residual as in section 8; plan and review run in one sequence by the operator | accepted |
| — | Found while waiting: after a refresh (a second apply), a role lists the policies of its own `aws_iam_role_policy` resources in `inline_policy`, which the state check took for an inline policy and would have forced a destroy | An inline entry that matches a policy resource of the same role is checked through that resource; any other still fails | fixed |

## 8. Open after all reviews

- Run records (`run.json`, `results.json`, `drill.json`) are hash-checked for consistency but not signed by a trusted runner identity; anyone who can commit can produce a consistent forged run. Provenance rests on the git history.
- IAM simulations (IAM-201/202) accept an implicit deny and do not supply condition context.
- The SSM path stages raw command output in the transfer bucket before redaction (encrypted, lab-only bucket, lifecycle expiry).
- A hard stop of the process during drill C can leave the drill rule; NET-101 then fails until it is removed.
- Drill C checks that the canary is isolated and then changes it in a separate call; something attached in between would see the drill rule for up to the drill's duration. The canary is used by nothing else (deferred from review 3).
- Policies rendered only at apply time are verified after apply, not before (R4-H1).
- The plan is tied to a commit by the clean-checkout check, not cryptographically: a plan made in another directory and reviewed here would still get this checkout's verdict. Plan and review are run by the same operator in one sequence (OWNER_ACTIONS step 6), and the state check after apply covers what the plan could not show.
- The plan gate has been tested on synthetic plans only. A real first-apply plan may be rejected where the gate cannot prove a value; it fails closed, and the fix is then made before apply.
- Teardown has no fallback to recorded resource IDs for a key that has lost both alias and tag.
- The instance group list on first apply (R2-N3) and Ansible's selection of a stale EC2 instance over SSM are not detectable before apply.

None of these is verified against AWS yet, because nothing has been deployed.
