# Cloud cost and deployment plan (AWS stage)

**Status: awaiting owner approval. No AWS resource has been created.**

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
| IAM: operator | The owner's existing non-root identity (IAM Identity Center profile `blueforge`). **Not created by this project** | Root credentials are never used |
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

Usage assumptions:
- The instance runs continuously while deployed.
- At most 1 GB of logs is ingested in total, across all four log groups.
- At most 2 GB is sent to the Internet: HTTPS responses to the owner's test traffic and drill traffic. Images and secrets go **to** the instance, and inbound transfer is not charged.
- 2 metric filters and 2 alarms, budgeted as 3 of each.
- About 9,000 CloudTrail PUTs a month (one delivery every ~5 minutes).
- At most 20,000 KMS requests and 100,000 SQS requests.

Two kinds of line:
- **Time-proportional** lines scale with hours deployed: 730 h for a month, 192 h for the 8-day window.
- **Volume-bounded** lines are capped by the usage assumptions. They are the same in both columns because the cap is a total, not a rate.

| Line | Kind | Per month (730 h) | 8-day window (192 h) |
|---|---|---|---|
| EC2 `t3a.small` ($0.0236 × h) | time | $17.23 | $4.53 |
| Public IPv4 ($0.005 × h) | time | $3.65 | $0.96 |
| EBS 20 GiB gp3 ($1.92 / month) | time | $1.92 | $0.50 |
| CloudWatch metrics (3) and alarms (3) ($1.20 / month) | time | $1.20 | $0.32 |
| KMS key ($1.00 / month) + requests (≤ 20,000: $0.06) | time + volume | $1.06 | $0.32 |
| S3: trail logs (≤ 1 GB, PUTs) and transfer bucket | time + volume | $0.07 | $0.02 |
| CloudWatch Logs (≤ 1 GB ingested and stored) | volume | $0.73 | $0.73 |
| Data transfer out (≤ 2 GB) | volume | $0.24 | $0.24 |
| SQS (≤ 100,000 requests) | volume | $0.04 | $0.04 |
| CloudTrail management events, first copy | — | $0.00 | $0.00 |
| EventBridge, SNS | volume | < $0.01 | < $0.01 |
| **Total before tax** | | **≈ $26.15** | **≈ $7.67** |
| VAT 10% if charged (see below) | | ≈ $2.62 | ≈ $0.77 |
| **Total with VAT** | | **≈ $28.77** | **≈ $8.44** |

**Reconciliation.** The 8-day column equals the monthly time-proportional
lines × 192/730, plus the same volume-bounded lines:

```
time-proportional:  17.23 + 3.65 + 1.92 + 1.20 + 1.00 + 0.07 = 25.07 per 730 h
  × 192/730                                                  =  6.59
volume-bounded:     0.73 + 0.24 + 0.04 + 0.06 (KMS requests) + 0.01 =  1.08
8-day total                                                  ≈  7.67
```

The earlier version of this plan showed EBS as $0.51 for 8 days.
$1.92 × 192/730 is $0.505, which rounds to $0.50; the total also lacked
SQS and data transfer, which this version adds.

**Fallback.** With `t3.small` the totals are ≈ $28.19 per month or ≈ $8.21
for 8 days before tax.

**Tax.** AWS's Vietnam tax page says AWS charges 10% VAT, added on top of the
price (tax-exclusive), to affected customers in Vietnam since 2025-07-01.
Business customers who register the required B2B tax details are not
charged. Which case applies depends on the account's billing details, which
are not known here, so both totals are shown.

**Against the $15 limit: dates.** Assumptions: `terraform apply` no earlier
than **Dec 6 00:00** and `terraform destroy` finished by **Dec 13 23:59**
(UTC+7, at most 192 h). All volume-bounded lines ($1.08) are counted on day 1,
so the figures below are upper bounds. Time-proportional cost is
$25.07 / 730 h ≈ **$0.0343 per hour ≈ $0.82 per day** (≈ $0.91 with VAT).

| End of day | Cumulative, before tax | With 10% VAT |
|---|---|---|
| Dec 6 (day 1) | $1.90 | $2.09 |
| Dec 7 (day 2) | $2.73 | $3.00 |
| Dec 8 (day 3) | $3.55 | $3.91 |
| Dec 9 (day 4) | $4.38 | $4.81 |
| Dec 10 (day 5) | $5.20 | $5.72 |
| Dec 11 (day 6) | $6.03 | $6.63 |
| Dec 12 (day 7) | $6.85 | $7.53 |
| Dec 13 (day 8) | $7.67 | $8.44 |

The approved window ends at ≈ $7.67 (≈ $8.44 with VAT), under $15. If the lab
were left running past Dec 13, $15 would be reached after ≈ 366 h with
VAT (**Dec 21, about 05:00**) or ≈ 405 h without (**Dec 22, about 21:00**).
Those dates are for information only: **Dec 13 is the teardown deadline**, and
running past it needs a separate approval from the owner, which this plan does
not assume. Teardown earlier than Dec 13, as soon as the cloud evidence is
captured, is preferred and lowers the cost by ≈ $0.82 per day saved.

AWS bills in UTC; with UTC+7 local dates, usage on the morning of a local day
belongs to the previous UTC day. Both days are in December, so the whole
window falls in one monthly budget.

If more time is needed, use the reduced design instead of extending:
1. Stop the instance between sessions. EC2 and public IPv4 stop, but EBS, KMS, alarms and storage continue (section 4: ≈ $0.14 per day).
2. Or deploy only for the measurement days and destroy in between. Terraform recreates the lab in minutes, and a new public IP means a new certificate.

## 4. Residual costs after shutdown

| Action | What keeps costing |
|---|---|
| **Stop** the instance (not the teardown) | EBS $1.92/month, KMS $1/month, alarms and metrics $1.20/month, log and S3 storage. The auto-assigned public IPv4 is released while stopped. **Stopping EC2 does not remove these costs** |
| **`terraform destroy`** | Expected: nothing. Every resource in section 1 is managed by Terraform, both buckets have `force_destroy`, and the root volume is deleted with the instance. The KMS key enters a 7-day pending-deletion state, which is not charged |
| Already incurred | Usage up to the moment of deletion is billed. Bills and Budgets lag usage by hours (section 5), so charges can still appear the day after teardown |
| Outside Terraform | The AWS Budgets budget (free) and the owner's IAM Identity Center setup (free) remain until the owner deletes them. No snapshots, AMIs, Elastic IPs or Marketplace subscriptions are created |

## 5. Window and spending controls

| Step | Date (2026) |
|---|---|
| Owner approves this plan and completes [OWNER_ACTIONS.md](OWNER_ACTIONS.md) steps 1–6 | Dec 5 |
| `terraform plan` + `blueforge plan-review` (section 6), then `terraform apply`; Ansible baseline; deploy | Dec 6 |
| Cloud verification, drill C, CloudWatch latency, Prowler | Dec 6–12 |
| `terraform destroy` and post-destroy verification (section 7) | **Dec 13** at the latest, earlier once the evidence is captured. No extension without a separate owner approval |

Spending controls:

1. **AWS Budgets** monthly cost budget of **$15**, created by the owner before `terraform apply`. Alerts by e-mail at actual 33% ($5), 67% ($10) and 100%, and at forecast 100%. Exact commands are in OWNER_ACTIONS.md.
2. **A budget alert is not a spending cap.** AWS states that Budgets information is updated up to three times a day, typically 8–12 hours apart. It also states that costs "may continue to increase" after a notification. Nothing stops or deletes resources automatically. The spending control is the fixed teardown date; the alerts are a backstop.
3. Tags `Project=blueforge` and `ExpiresOn` on every taggable resource. They can be activated as cost allocation tags for Cost Explorer, but activation is not retroactive and takes up to a day, so the budget is account-level.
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
```

`aws-leftovers` searches read-only, using BlueForge names, prefixes and the
`Project=blueforge` tag. It looks for instances, volumes, snapshots, Elastic
IPs, VPCs, security groups, buckets, log groups, the KMS key, the topic, the
queue, the trail, the EventBridge rule, alarms and the two roles.
The only finding that does not fail it is the KMS key in `PendingDeletion`,
which is not charged.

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

1. **Approve** section 1, region `ap-southeast-1`, the $15 budget, the window (Dec 6–13, destroy by Dec 13) and the resource lifetime. Approving the budget or the estimate is not approval to run `terraform apply`; that is a separate, explicit approval of the reviewed plan.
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
