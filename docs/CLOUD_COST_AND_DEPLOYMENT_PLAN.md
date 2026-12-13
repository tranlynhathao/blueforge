# Cloud cost and deployment plan (AWS stage)

**Status: not deployed. The project was closed on 2026-12-13 without the AWS session; no AWS resource was ever created and no cost was incurred.** The plan is kept as the reviewed design.

**Deployment model (owner decision, 2026-12-04): one session of at most 8
hours, then destroy the same day.** BlueForge is a personal portfolio lab,
not a production system. Target spend is USD 1–2; the $15 budget is only a
safety alert. Controls that cannot be verified inside the session are marked
`NOT_TESTED`, not chased by extending the deployment.

This plan is the gate for every AWS action in the project (see AGENTS.md).
Approving it approves the resources, region, budget, CIDR and time window
below, nothing more. The concrete owner steps are in
[OWNER_ACTIONS.md](OWNER_ACTIONS.md).

## 1. What will be deployed

The same three containers as the local stack run on one x86-64 EC2 instance,
with AWS-native controls around them. The resources are defined in
`infra/terraform/`, and every taggable one carries `Project=blueforge` and
`ExpiresOn`.

| Resource | Configuration | Why |
|---|---|---|
| VPC | 1 VPC, 1 public subnet, Internet gateway, no NAT gateway | NAT gateways bill per hour. The host needs egress only for patching and service endpoints |
| Security group `blueforge-edge` | Ingress **TCP 443 only**, from the CIDRs given at apply time (no default). Egress TCP 443 and TCP 80 to any address; no DNS rule (the VPC resolver is reachable regardless) | No SSH: administration goes through SSM Session Manager. Unrestricted-destination egress is a documented scanner exception (Trivy AWS-0104, [EXCEPTIONS.md](EXCEPTIONS.md) EXC-002) |
| Default security group | All rules removed | Anything launched without an explicit group has no connectivity |
| Security group `blueforge-canary` | No rules, attached to nothing, tag `Purpose=detection-drill` | The only target of drill C. Changing it never exposes anything |
| EC2 | `t3a.small` (x86-64, 2 vCPU, 2 GiB), Amazon Linux 2023, IMDSv2 required, no key pair, CPU credits `standard`, detailed monitoring off | Smallest x86-64 size that fits Nginx/ModSecurity, the API and PostgreSQL. `t3.small` is the fallback if `t3a` is unavailable |
| EBS | 20 GiB gp3 root volume, encrypted, deleted on termination, tagged | |
| IAM: runtime role | Instance profile with `AmazonSSMManagedInstanceCore`, log delivery to the BlueForge log groups only, and object access to the transfer bucket | The host can ship logs and be managed, nothing else |
| IAM: verifier role (CI) | Trusted only by GitHub OIDC with exact conditions on the immutable subject, repository and owner IDs, branch `main`, the workflow file and the dispatching user (`infra/terraform/github-oidc.json`; no GitHub environment, see OWNER_ACTIONS step 8). **Read-only**: describe calls, `iam:SimulatePrincipalPolicy` on the lab roles, reading the lab log groups | CI checks the cloud controls without long-lived keys and cannot change them |
| IAM: operator | The owner's existing non-root identity (profile `blueforge`: an IAM user through `aws login`, or IAM Identity Center). **Not created by this project** | Root credentials are never used |
| KMS | 1 customer managed key, yearly rotation, 7-day deletion window | Encrypts the trail, both buckets, the log groups, the topic and the queue. EventBridge and CloudWatch can publish to an encrypted topic only if the key policy allows them, which AWS managed keys do not |
| CloudWatch Logs | `/blueforge/edge`, `/blueforge/api`, `/blueforge/db`, `/blueforge/events`; **14-day retention**; KMS | Retention bounds storage cost and the data kept |
| Metric filters and alarms | 2 filters, 2 alarms (DET-WAF-001, DET-APP-001); patterns read from `detections/*.yaml` → SNS | The local runner and CloudWatch match the same events |
| CloudTrail | 1 single-region trail, management events, log file validation, private S3 bucket (SSE-KMS, versioning, public access blocked, TLS-only policy, 30-day lifecycle, `force_destroy`) | Source for DET-CLOUD-001 and for investigation |
| S3 transfer bucket | Private, SSE-KMS, 1-day expiry, `force_destroy` | Ansible's SSM connection and SSM Run Command output go through it |
| EventBridge | 1 rule on the default bus for security-group API calls (DET-CLOUD-001) with 2 targets: SNS, and the `/blueforge/events` log group | The log target lets drill C measure delivery time |
| SNS | 1 topic. Subscriptions: the owner's e-mail (given at apply time, never committed) and the drill queue | |
| SQS | `blueforge-drill-alerts`, KMS-encrypted, 1-day retention, writable only by the topic | Drill C confirms that SNS delivered the alert and measures when. E-mail arrival is confirmed by the owner separately |
| Terraform state | Local file on the owner's machine, git-ignored, never committed | |

Not included: load balancer, NAT gateway, Elastic IP, VPC endpoints, VPC flow
logs, GuardDuty, Security Hub, AWS Config, Route 53, RDS, EKS. Each would add
cost without being needed for the controls in scope.

## 2. Prices used

Region: **Asia Pacific (Singapore), `ap-southeast-1`**. On-demand prices in
USD, from the AWS Price List bulk files, the machine-readable source behind
the public pricing pages. Retrieved 2026-12-02, plus 2026-12-03 for SQS and
data transfer. Pages that are not in the Price List were read on 2026-12-03.

| Item | Price | Source |
|---|---|---|
| EC2 `t3a.small` Linux | $0.0236 / hour | Price List, EC2, Singapore |
| EC2 `t3.small` Linux (fallback) | $0.0264 / hour | same |
| Public IPv4 address, in use | $0.005 / hour | Price List `AmazonVPC` (2026-11-30) |
| EBS gp3 storage | $0.096 / GB-month (baseline IOPS and throughput included) | Price List, EBS, Singapore |
| CloudWatch Logs ingestion (Standard) | $0.70 / GB | Price List `AmazonCloudWatch` (2026-11-25) |
| CloudWatch Logs storage | $0.03 / GB-month | same |
| CloudWatch custom metric | $0.30 / metric-month | same |
| CloudWatch standard alarm | $0.10 / alarm-month | same |
| KMS customer managed key | $1.00 / key-month, **prorated hourly** | Price List `awskms` (2026-11-25); proration from the KMS pricing page |
| KMS key scheduled for deletion | **no charge** ("There is no charge for customer managed KMS keys that you manage and are scheduled for deletion"). Cancelling the deletion bills the key as if never scheduled | KMS pricing page |
| KMS requests | $0.03 / 10,000 | Price List `awskms` |
| CloudTrail management events, first copy | $0.00 | Price List `AWSCloudTrail` (2026-11-25) |
| S3 Standard storage / PUT | $0.025 / GB-month; $0.005 / 1,000 PUT | Price List `AmazonS3` (2026-11-29) |
| EventBridge events | $1.00 / million | Price List `AWSEvents` (2026-11-25) |
| SNS e-mail | first 1,000 / month free, then $2.00 / 100,000 | Price List `AmazonSNS` (2026-11-25) |
| SQS standard requests | $0.40 / million | Price List `AWSQueueService` (2026-11-25) |
| Data transfer out to the Internet | $0.12 / GB ("first 10 TB / month data transfer out beyond the global free tier") | Price List `AWSDataTransfer` (2026-11-19) |
| AWS Budgets (alerts only) | free ("You can monitor and receive notifications on your budgets free of charge"); the first two action-enabled budgets are free | AWS Budgets pricing page |

**No free tier is assumed** for any line. The global data-transfer free tier
and the SQS and SNS free tiers would only lower the figures. The only $0
figures are those the sources state.

## 3. Estimate

Usage assumptions (upper bounds; a single session uses far less):
- The instance runs from `terraform apply` to `terraform destroy`, at most **8 hours**; the hard limit used for the bound is 12 hours.
- At most 1 GB of logs is ingested in total, across all four log groups.
- At most 2 GB is sent to the Internet: HTTPS responses to the owner's test traffic and drill traffic. Inbound transfer is not charged.
- 2 metric filters and 2 alarms, budgeted as 3 of each.
- At most 20,000 KMS requests and 100,000 SQS requests.

Two kinds of line:
- **Time-proportional** lines scale with hours deployed. EC2, public IPv4 and EBS bill per second or hour; the KMS key and CloudWatch custom metrics are prorated hourly. Alarms are treated the same way; if they were billed for a whole month they would add at most $0.30.
- **Volume-bounded** lines are capped by the usage assumptions. The cap is a total, so it is counted in full even for a short session.

| Line | Kind | Per month (730 h), for reference | One session, 8 h |
|---|---|---|---|
| EC2 `t3a.small` ($0.0236 × h) | time | $17.23 | $0.19 |
| Public IPv4 ($0.005 × h) | time | $3.65 | $0.04 |
| EBS 20 GiB gp3 ($1.92 / month) | time | $1.92 | $0.02 |
| CloudWatch metrics (3) and alarms (3) ($1.20 / month) | time | $1.20 | $0.01 |
| KMS key ($1.00 / month, prorated) | time | $1.00 | $0.01 |
| S3: trail logs and transfer bucket | time + volume | $0.07 | < $0.01 |
| KMS requests (≤ 20,000) | volume | $0.06 | $0.06 |
| CloudWatch Logs (≤ 1 GB ingested and stored) | volume | $0.73 | $0.73 |
| Data transfer out (≤ 2 GB) | volume | $0.24 | $0.24 |
| SQS (≤ 100,000 requests) | volume | $0.04 | $0.04 |
| CloudTrail management events, first copy | — | $0.00 | $0.00 |
| EventBridge, SNS | volume | < $0.01 | < $0.01 |
| **Total before tax (upper bound)** | | **≈ $26.15** | **≈ $1.35** |
| VAT 10% if charged (see below) | | ≈ $2.62 | ≈ $0.14 |
| **Total with VAT (upper bound)** | | **≈ $28.77** | **≈ $1.49** |

**Reconciliation.**

```
time-proportional:  17.23 + 3.65 + 1.92 + 1.20 + 1.00 + 0.07 = 25.07 per 730 h  ≈ $0.0343 per hour
  × 8 h                                                      =  0.27
volume-bounded:     0.73 + 0.24 + 0.04 + 0.06 + 0.01         =  1.08
one session (8 h)                                            ≈  1.35
```

| Session length | Before tax | With 10% VAT |
|---|---|---|
| 6 h | $1.29 | $1.41 |
| 8 h (planned maximum) | $1.35 | $1.49 |
| 12 h (hard limit, overrun) | $1.49 | $1.64 |

Most of the bound is the volume caps. A session that ingests about 0.1 GB of
logs and sends about 0.2 GB costs about **$0.40**. Even a session left
running for a full extra day adds only ≈ $0.82 (≈ $0.91 with VAT), so the
target of USD 1–2 holds with a wide margin; the reason to destroy on the same
day is discipline and exposure, not the budget.

**Fallback.** With `t3.small` ($0.0264 / hour) the 8-hour bound is ≈ $1.37
before tax.

**Tax.** AWS's Vietnam tax page says AWS charges 10% VAT, added on top of the
price (tax-exclusive), to affected customers in Vietnam since 2025-07-01.
Business customers who register the required B2B tax details are not
charged. Which case applies depends on the account's billing details, which
are not known here, so both totals are shown.

**Minimum charges.** EC2 Linux on-demand is billed per second with a
60-second minimum. CloudWatch Logs storage, S3 storage and KMS are prorated,
and the KMS key is not charged once it is scheduled for deletion
(section 2). No line in this plan has a monthly minimum.

## 4. Residual costs after shutdown

| Action | What keeps costing |
|---|---|
| **Stop** the instance (not the teardown) | EBS $1.92/month, KMS $1/month, alarms and metrics $1.20/month, log and S3 storage. The auto-assigned public IPv4 is released while stopped. **Stopping EC2 does not remove these costs** |
| **`terraform destroy`** | Expected: nothing. Every resource in section 1 is managed by Terraform, both buckets have `force_destroy`, and the root volume is deleted with the instance. The KMS key enters a 7-day pending-deletion state, which is not charged |
| Already incurred | Usage up to the moment of deletion is billed. Bills and Budgets lag usage by hours (section 5), so charges can still appear the day after teardown |
| Outside Terraform | The AWS Budgets budget (free) and the owner's identity setup (free) remain until the owner deletes them. No snapshots, AMIs, Elastic IPs or Marketplace subscriptions are created |

## 5. Window and spending controls

One session on **Dec 11, 2026** (fallback Dec 12),
started in the morning (UTC+7) so that teardown is finished the same evening.
Nothing runs overnight. `T` is the time `terraform apply` completes.

| Time | Step | Leaves `NOT_TESTED` if not done |
|---|---|---|
| before `T` | Budget in place; pre-deployment inventory (`scripts/aws-inventory.sh before`), `aws-leftovers` exit 0, GitHub OIDC provider checked, teardown permissions of the operator identity simulated (`iam simulate-principal-policy`); plan + `plan-review`; owner approval of the plan hash | — (no apply without it) |
| `T` + 0:15 | `plan-review --state` on the applied state; failure → destroy at once | everything |
| `T` + 1:30 | `blueforge drill -s baseline -e aws` (Ansible baseline applied twice; the second run must change nothing), then `deploy.yml` | LNX-102, host and container controls |
| `T` + 3:00 | `blueforge verify -e aws` (IAM simulation and DryRun denials, SSM, security groups, external port scan, TLS and WAF at the edge, CloudTrail, log delivery, detection sync, drift, Prowler as VUL-101); then `cloud-verify.yml` through GitHub OIDC | the failing or blocked controls |
| `T` + 4:30 | Drill C, `blueforge drill -s cloud-change -e aws` (CloudTrail → EventBridge → SNS → SQS, canary group only); the owner confirms the e-mail arrived | DET-CLOUD-001 |
| `T` + 6:00 | Screenshots, `blueforge publish`, export of sanitized evidence | — |
| `T` + 6:30 | **Destroy starts** (section 7), `aws-leftovers` | — |
| `T` + 8:00 | **Hard stop**: destroy must have started, whatever is still open | — |

Destroy starts as soon as the evidence is collected; `T` + 6:30 is the
latest start, not a target. The owner signs in (`aws login`) right before the
plan: the CLI refreshes the credentials for up to 12 hours, which covers the
session and the teardown, and a new `aws login` resumes a teardown if the
login ends first.

Drills A (WAF) and B (enumeration) read the local stack's logs and run only
locally; on AWS the WAF and application detections are covered by the edge
controls, LOG-102 and DET-101 inside `verify -e aws`.

Stop rules:
1. A step that is blocked for more than **45 minutes** is abandoned: its controls stay `NOT_TESTED` with the reason, and the session moves on.
2. At `T` + 6:30, or earlier if the remaining steps are blocked, evidence is exported as it stands and teardown starts. The session is not extended to make a control pass.
3. If `plan-review --state` fails, or anything unexpected becomes reachable from the Internet, destroy first and investigate afterwards.
4. A second session needs a new plan, a new approval and the same budget check. It is not assumed.

Spending controls:

1. **AWS Budgets** monthly cost budget of **$15**, created by the owner before `terraform apply`, as a safety alert only. Alerts by e-mail at actual 33% ($5), 67% ($10) and 100%, and at forecast 100%. Exact commands are in OWNER_ACTIONS.md.
2. **A budget alert is not a spending cap.** AWS states that Budgets information is updated up to three times a day, typically 8–12 hours apart, so during a single session the budget will usually not have refreshed at all. The spending control is the same-day teardown; the alerts are a backstop for a teardown that failed.
3. Tags `Project=blueforge` and `ExpiresOn` (set to the session date) on every taggable resource. Activating them as cost allocation tags is not needed for one session.
4. Nothing in the plan has a fixed cost that persists after destroy: no reserved instances, savings plans, domains or Marketplace products.

## 6. Plan review checklist (before `terraform apply`)

```sh
cd infra/terraform
terraform init
terraform plan -out=blueforge.tfplan            # git-ignored
terraform show -json blueforge.tfplan > blueforge.tfplan.json   # git-ignored; contains the e-mail and CIDR
cd ../.. && uv run blueforge plan-review --plan infra/terraform/blueforge.tfplan.json -e aws
```

`plan-review` fails unless all of these hold:

- [ ] only resource types from section 1 (no NAT gateway, load balancer, Elastic IP, database or cluster)
- [ ] first apply is create-only: nothing deleted, replaced or updated
- [ ] every ingress rule is TCP 443 from an approved CIDR; no inline or default-group rules
- [ ] the instance is `t3a.small` or `t3.small`, requires IMDSv2, and has no key pair
- [ ] account ID and region match `environments/aws.yaml`; the provider pins `allowed_account_ids`
- [ ] every taggable resource carries `Project=blueforge`
- [ ] policies: no wildcard, IAM-write, PassRole, STS or execution action; identity-policy resources inside the lab; resource policies name only allowlisted services (acting for this account) or the account root; role trust only EC2 or the exact GitHub OIDC identity in `github-oidc.json`
- [ ] the instance uses only the edge group and the runtime instance profile; one unaliased `hashicorp/aws` provider; data sources from the read-only allowlist; a single-region trail
- [ ] the Terraform source has no `dynamic` block and every policy argument is a plain policy document reference

Policies that reference resources created in the same apply are only rendered
at apply time. Right after apply, `terraform show -json > blueforge.state.json`
and `blueforge plan-review --state` check every policy as applied; a failure
means destroy, not repair ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 7).

The owner also reads the plan summary line (`Plan: N to add, 0 to change, 0 to
destroy`) and confirms that it changes nothing outside BlueForge.

## 7. Teardown and post-destroy verification

```sh
cd infra/terraform && terraform destroy          # review the list: BlueForge resources only
terraform state list                              # must print nothing
cd ../.. && uv run blueforge aws-leftovers -e aws # exit 0: nothing billable left
scripts/aws-inventory.sh after                    # compared with the pre-deployment inventory
```

`aws-leftovers` searches read-only, using BlueForge names, prefixes and the
`Project=blueforge` tag. It looks for instances, volumes, snapshots, Elastic
IPs, VPCs, security groups, buckets, log groups, the KMS key, the topic, the
queue, the trail, the EventBridge rule, alarms and the two roles.
Two findings do not fail it: the lab's KMS key in `PendingDeletion` (AWS
keeps a key for a 7–30 day waiting period, 7 here, and does not charge for
it), and a GitHub OIDC provider without the `Project=blueforge` tag, which
existed before the lab and is never changed or deleted. The account does not
have to be empty: the inventory taken before apply is compared with the one
taken after destroy, and the only expected difference is that key.

`terraform.tfstate` is kept until these checks and the next day's billing
check pass; if destroy stopped partway, the state is what lets Terraform
finish it. The JSON exports and plan files are deleted at the same time.

Then, in the console:
- [ ] Billing → Bills: the current month shows no BlueForge service still accruing on the next day
- [ ] Cost Explorer, daily granularity, the day after teardown: EC2, VPC (public IPv4) and EBS cost ≈ $0
- [ ] EC2 → Elastic IPs and Volumes in `ap-southeast-1`: none with `Project=blueforge`
- [ ] Keep the Budgets budget until the month's bill closes, then delete it if no longer wanted

## 8. Security of the deployment process

- Terraform runs only from the owner's machine with the `blueforge` SSO profile. The provider pins `allowed_account_ids`, so a wrong profile fails before any change. CI uses only the read-only verifier role.
- Terraform state and plan files stay local and git-ignored (`*.tfstate*`, `*.tfplan`, `*.tfplan.json`, `.terraform/`). SEC-002 fails if a state file is ever tracked. The state and the plan contain the alert e-mail address and the approved CIDR, and no passwords: Terraform creates none.
- Application secrets are generated on the owner's machine by `scripts/gen-aws-secrets.sh` into `.secrets/aws/` (git-ignored).
  - They are copied to the instance by `configuration/ansible/deploy.yml` over the SSM connection, which stages files in the KMS-encrypted transfer bucket. The bucket has a 1-day expiry.
  - The lab CA's private key never leaves the owner's machine.
- **Certificate strategy.** The edge presents a certificate for `blueforge.lab` and the instance's public IP, issued by a private lab CA (30-day CA, 14-day leaf). It is **not publicly trusted**.
  - Clients verify it explicitly with `lab-ca.crt`: the runner via `edge.ca_file`, curl via `--cacert`.
  - TLS verification is never disabled.
  - The site and docs describe it as private-CA HTTPS, never as public trusted HTTPS.
- The instance has no SSH key pair and no port 22 rule. SSM sessions are recorded by CloudTrail.

## 9. Decisions needed from the owner

See [OWNER_ACTIONS.md](OWNER_ACTIONS.md) for the exact steps. In short:

1. **Approve** section 1, region `ap-southeast-1`, the $15 budget as an alert, and one session of at most 8 hours on a named day between Dec 6 and Dec 13, destroyed the same day. Approving the budget or the estimate is not approval to run `terraform apply`; that is a separate, explicit approval of the reviewed plan.
2. **Provide** a non-root AWS identity as the SSO profile `blueforge`, after repairing the AWS CLI.
3. **Provide** the client CIDR(s) allowed on port 443.
4. **Provide** the alert e-mail address, passed at apply time and not committed.
5. **Approve** the GitHub repository (private) and its first push, for the OIDC verifier role and CI.

## 10. What stays NOT_TESTED until approval

All AWS controls in `controls/80-aws.yaml` and `controls/70-host.yaml`
(`LNX-102`), plus the AWS scope of NET-002, CTR-001 and the edge controls. This includes:
- IAM simulation and DryRun denials, and SSM probes
- security-group exposure from the Internet
- CloudTrail logging status
- CloudWatch delivery and alarm latency
- drill C, Prowler and Terraform drift

The runner reports these as `NOT_TESTED`, and the evidence site shows them as
not tested.
