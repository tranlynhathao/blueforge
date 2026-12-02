# Cloud cost and deployment plan (AWS stage, P1)

**Status: awaiting owner approval. No AWS resource has been created.**

This plan is the gate for every AWS action in the project (see AGENTS.md).
Approving it means approving the resources, region, budget and time window
below, nothing more.

## 1. What will be deployed

The same three containers as the local stack, on one x86-64 EC2 instance,
with AWS-native controls around it.

| Resource | Configuration | Why |
|---|---|---|
| VPC | 1 VPC, 1 public subnet, Internet gateway, no NAT gateway | NAT gateways bill per hour; the host needs egress only for image pulls and patching |
| Security group `blueforge-edge` | Ingress **TCP 443 only**, from the CIDRs given at apply time (no default); egress TCP 443, TCP 80, UDP 53 to any address | No SSH: administration goes through SSM Session Manager. Unrestricted-destination egress is a documented scanner exception (Trivy AWS-0104, see VUL-002) |
| Default security group | All rules removed | Anything launched without an explicit group has no connectivity |
| Security group `blueforge-canary` | No rules, attached to nothing | Target for the cloud-change drill (C); changing it never exposes anything |
| EC2 | `t3a.small` (x86-64, 2 vCPU, 2 GiB), Amazon Linux 2023, IMDSv2 required, **CPU credits `standard`** (no burst surcharges), detailed monitoring off | Smallest x86-64 size that fits Nginx/ModSecurity, the API and PostgreSQL. `t3.small` is the fallback if `t3a` is unavailable in the subnet's AZ |
| EBS | 20 GiB gp3 root volume, encrypted (AWS-managed key) | |
| IAM: runtime role | Instance profile with `AmazonSSMManagedInstanceCore`, log delivery to the BlueForge log groups only, and object access to the Ansible transfer bucket | The workload host can ship logs and be managed; nothing else |
| IAM: verifier role (CI) | Trusted only by GitHub OIDC for one repository and one ref (exact `sub` match, no wildcards); **read-only**: describe calls, `iam:SimulatePrincipalPolicy` on the lab roles, reading the lab log groups | CI verifies the cloud controls without long-lived keys and without any permission to change them. Deploying from CI would need a remote state backend with locking; it is out of scope |
| IAM: admin | The operator's existing non-root identity (IAM Identity Center or IAM user with MFA). **Not created by this project** | Root credentials are never used |
| KMS | 1 customer managed key, yearly rotation, 7-day deletion window | Encrypts the trail, both buckets, the log groups and the alert topic. AWS managed keys cannot be used: EventBridge and CloudWatch alarms can publish to an encrypted topic only if its key policy allows them |
| CloudWatch Logs | Log groups `/blueforge/edge`, `/blueforge/api`, `/blueforge/db`, **14-day retention**, KMS-encrypted | Retention bounds storage cost and data kept |
| Metric filters + alarms | 2 filters and 2 alarms (DET-WAF-001, DET-APP-001), patterns read from `detections/*.yaml` → SNS | The local runner and CloudWatch match the same events |
| CloudTrail | 1 single-region trail, management events, log file validation, to a private S3 bucket (SSE-KMS, versioning, public access blocked, TLS-only policy, 30-day lifecycle) | Source for DET-CLOUD-001 and for investigation |
| S3 transfer bucket | Private, SSE-KMS, 1-day expiry | Ansible's SSM connection copies modules through S3 |
| EventBridge | 1 rule on the default bus matching security-group API calls (DET-CLOUD-001) → SNS | |
| SNS | 1 topic, 1 e-mail subscription (address given at apply time, never committed) | |
| Terraform state | Local file on the operator's machine, git-ignored, never committed. A remote backend (S3 with locking) is optional and is not in this estimate | |

Not included: load balancer, NAT gateway, VPC endpoints, VPC flow logs, GuardDuty,
Security Hub, AWS Config, Route 53 domains, RDS. Each would add cost without
being needed to demonstrate the controls in scope; GuardDuty and Security Hub
are named as next steps in the final docs instead.

## 2. Prices used

Region: **Asia Pacific (Singapore), `ap-southeast-1`** (closest region to Ho
Chi Minh City with every service above). On-demand prices, USD, from the AWS
Price List (the machine-readable source behind the public pricing pages),
retrieved 2026-12-02:

| Item | Price | Source file (publication date) |
|---|---|---|
| EC2 `t3a.small` Linux | $0.0236 / hour | EC2 on-demand price map, Singapore, Linux |
| EC2 `t3.small` Linux (fallback) | $0.0264 / hour | same |
| Public IPv4 address, in use | $0.005 / hour | `AmazonVPC` (2026-11-30) |
| EBS gp3 storage | $0.096 / GB-month (3,000 IOPS and 125 MB/s baseline included) | EBS price map, Singapore |
| CloudWatch Logs ingestion (Standard) | $0.70 / GB | `AmazonCloudWatch` (2026-11-25) |
| CloudWatch Logs storage | $0.03 / GB-month | same |
| CloudWatch Logs Insights scanned | $0.007 / GB | same |
| CloudWatch custom metric (first 10,000) | $0.30 / metric-month | same |
| CloudWatch standard alarm | $0.10 / alarm-month | same |
| KMS customer managed key | $1.00 / key-month | `awskms` (2026-11-25) |
| KMS symmetric requests | $0.03 / 10,000 | same |
| CloudTrail management events, first copy | $0.00 ("free event recorded") | `AWSCloudTrail` (2026-11-25) |
| S3 Standard storage | $0.025 / GB-month | `AmazonS3` (2026-11-29) |
| S3 PUT requests | $0.005 / 1,000 | same |
| EventBridge custom/partner events | $1.00 / million | `AWSEvents` (2026-11-25) |
| SNS e-mail notifications | first 1,000 / month free, then $2.00 / 100,000 | `AmazonSNS` (2026-11-25) |

**Not priced from the price list:** data transfer out to the Internet (the
EC2 offer file is too large to process here), and whether EventBridge charges
for CloudTrail-delivered AWS API events on the default bus. Both are bounded
below by volume: the lab serves only the operator's test traffic (well under
1 GB) and a few dozen security-group events. **No free tier is assumed** for
any line; the only $0 figures are those the price list itself states.

## 3. Estimate

Usage assumptions: the instance runs continuously while deployed; at most
1 GB of logs ingested per month; 2 metric filters and 2 alarms (budgeted as 3
of each for margin); under 1 GB of CloudTrail logs in S3 with about 9,000
PUTs a month (one delivery every ~5 minutes); at most 20,000 KMS requests.

| Line | Per month (730 h) | 8-day window (192 h) |
|---|---|---|
| EC2 `t3a.small` | $17.23 | $4.53 |
| Public IPv4 | $3.65 | $0.96 |
| EBS 20 GiB gp3 | $1.92 | $0.51 |
| CloudWatch Logs (≤ 1 GB ingest + storage) | $0.73 | $0.73 |
| CloudWatch metrics (3) + alarms (3) | $1.20 | $0.32 |
| CloudTrail (management events, first copy) | $0.00 | $0.00 |
| S3 for trail logs (≤ 1 GB, ~9,000 PUTs) and transfer bucket | $0.07 | $0.03 |
| KMS key (1) + requests (≤ 20,000) | $1.06 | $0.32 |
| EventBridge, SNS | < $0.01 | < $0.01 |
| **Total (excluding data transfer, tax)** | **≈ $25.86** | **≈ $7.40** |

With the `t3.small` fallback the monthly total is ≈ $27.90. The KMS key is
billed for as long as it exists; after `terraform destroy` it stays in the
pending-deletion state for 7 days.

Taxes (if the account is billed in Vietnam) are not included.

## 4. Proposed window and controls on spending

| Step | Date (2026) |
|---|---|
| Owner approves this plan; operator provides a non-root identity and the region confirmation | Dec 5 |
| `terraform apply`; Ansible baseline; deploy images by digest | Dec 6 |
| Cloud verification, drill C, CloudWatch latency measurements, Prowler | Dec 6–12 |
| `terraform destroy`; confirm with `terraform show` (empty) and the billing console | **Dec 13** at the latest |

Spending controls:

1. An **AWS Budgets** cost budget of **$15** with alerts at 50%, 80% and 100%
   (actual) to the operator, created before `terraform apply`. (Budgets'
   own pricing was not checked here and is not part of the estimate.)
2. Every resource carries the tags `Project=blueforge` and
   `ExpiresOn=2026-12-13`; Cost Explorer can filter on them once activated.
3. `terraform destroy` is the documented teardown; the CloudTrail bucket is
   created with `force_destroy` so it cannot be left behind.
4. Nothing in the plan runs at a fixed cost that persists after destroy
   (no reserved instances, savings plans, domains or marketplace products).

## 5. Security of the deployment process

- Terraform runs only from the operator's machine with the admin identity.
  The provider pins `allowed_account_ids`, so a wrong profile fails before
  any change. CI uses the read-only verifier role.
- Terraform state stays local and git-ignored (`*.tfstate*`, `.terraform/`).
  SEC-002 fails if one is ever tracked. The state contains resource IDs and
  the SNS e-mail address; it contains no passwords because none are created by
  Terraform.
- Application secrets (database passwords, API tokens, TLS key) are generated
  on the instance by the Ansible play and never leave it.
- The instance has no SSH key pair and no port 22 rule; SSM sessions are
  logged by CloudTrail.

## 6. Decisions needed from the owner

1. **Approve** the resources in section 1, region `ap-southeast-1`, the
   budget of $15 and the window Dec 6–13.
2. **Provide an AWS identity** that is not the root user, with permission to
   create the resources above, configured for the AWS CLI on the operator
   machine (the AWS CLI currently installed there fails to start and must be
   repaired or reinstalled first).
3. **Allowed client CIDR(s)** for port 443 (no default; the operator's current IP is the suggestion).
4. **E-mail address** for alerts (passed at apply time; not committed).
5. **GitHub repository** for the OIDC CI role. A private repository is enough;
   no public repository is created and nothing is pushed without approval.

## 7. What stays NOT_TESTED until approval

IAM simulation and SSM probes, security-group exposure from the Internet,
CloudTrail logging status, CloudWatch delivery and alarm latency, drill C,
Prowler, Terraform drift. The runner reports these as `NOT_TESTED`, and the
README status table keeps "AWS deployment: not deployed".
