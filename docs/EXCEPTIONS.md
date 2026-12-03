# Accepted control exceptions

Each exception names the control, the reason, the compensating controls, an
owner and a review date. Controls reference exceptions by ID (`exception:` in
`controls/*.yaml`); the runner marks the affected observation as exempt rather
than passing it silently.

## EXC-001: edge container root filesystem is writable

| | |
|---|---|
| Control | CTR-001, observation "edge: read-only root filesystem" |
| Reason | The OWASP CRS image renders Nginx and ModSecurity configuration at start-up: `envsubst` writes into `/etc/nginx`, and the CRS scripts edit `/etc/modsecurity.d/setup.conf` and `/opt/owasp-crs/crs-setup.conf` in place with `sed -i` and `ed`. A read-only root filesystem makes the container fail at start. |
| Compensating controls | Runs as `nginx` (UID 101), `cap_drop: ALL`, `no-new-privileges`, no host mounts, 256 MiB / 256 PIDs limits, `/tmp` on tmpfs. All verified by CTR-001. |
| Residual risk | Code execution inside Nginx could alter its own configuration or rules until the container is recreated. Detection: DRF-001 compares the running container definition, not files inside it, so it would **not** see such a change. |
| Removal plan | Render the configuration at image build time (or in an init container writing to a tmpfs volume) and run the edge with `read_only: true`. |
| Owner | Project owner |
| Review by | 2027-01-31 |

## EXC-002: workload host egress is not limited by destination

| | |
|---|---|
| Control | VUL-002 (Trivy AWS-0104 "security group rule should not allow unrestricted egress"), skipped with this reason in `controls/60-supply-chain.yaml`; scope enforced by NET-101 |
| Rule | Security group `blueforge-edge` allows outbound TCP 443 and TCP 80 to `0.0.0.0/0`. Nothing else leaves the host: no UDP, no other ports. |
| Reason | The host must reach the Amazon Linux package repositories, SSM, S3 (Ansible transfer, Run Command output) and CloudWatch Logs. Their public endpoints have no fixed address range in this design. The way to remove the exception is VPC endpoints (interface endpoints for SSM, SSM messages, EC2 messages and CloudWatch Logs, plus a gateway endpoint for S3) and a local package mirror. Interface endpoints are billed per endpoint-hour, in each AZ used, and would cost more than the rest of the lab together. |
| Risk | If the edge or the host is compromised, an attacker can send data to, or receive commands from, any HTTPS or HTTP server on the Internet. A security group cannot see hostnames, so this cannot be narrowed to "AWS only" without endpoints or a proxy. |
| Narrowed so far | The UDP 53 rule of the first design was removed. AWS documents that security groups "cannot block DNS requests to or from the Route 53 Resolver" (VPC+2), so the rule only permitted DNS to resolvers outside AWS, a tunnelling channel with no use here. Port 80 remains for package mirrors that redirect over HTTP. Whether it can be removed is checked during deployment: with only 443 open, `dnf check-update` and the SSM agent must still work. |
| Compensating controls | The API and database containers sit on `internal: true` Docker networks with no route out (NET-002). Only the edge container reaches the host network. No SSH and no inbound rule except 443 from approved CIDRs (NET-101). IMDSv2 required (HST-101, LNX-ID-01). The runtime role can write only to the BlueForge log groups and the transfer bucket, so stolen instance credentials cannot reach other resources (IAM-202). CloudTrail records the role's API calls. |
| Residual risk | Exfiltration by a compromised edge over HTTPS would not be detected: there are no VPC flow logs and no DNS query logging in this lab (both are listed as next steps). Accepted for a short-lived lab with synthetic data only. Not acceptable for a system holding real customer data. |
| Owner | Project owner |
| Review by | Before any deployment longer than the approved window, or 2027-01-31 |

## EXC-003: the deploying identity has administrator permissions

| | |
|---|---|
| Control | Least privilege for the human operator who runs `terraform apply` and `destroy` (independent review 1, IAM finding) |
| Rule | The IAM Identity Center permission set used through the `blueforge` profile is `AdministratorAccess` for the approved window ([OWNER_ACTIONS.md](OWNER_ACTIONS.md) step 3). It includes `iam:PassRole`, role and policy creation, and policy attachment. |
| Reason | Terraform creates IAM roles, an instance profile, an OIDC provider, KMS keys and policies. A custom deployer policy that does this but cannot escalate needs permission boundaries and resource-scoped `iam:PassRole`, and it can only be trusted after a real apply and destroy have exercised it. Writing one untested would either break the deployment or give a false sense of restriction. |
| Compensating controls | Temporary SSO credentials (no access keys), never root. The plan gate rejects identity policies with wildcard, IAM-write, PassRole, STS or execution grants and managed policies outside the allowlist, before apply. `allowed_account_ids` pins the provider to the lab account. CloudTrail records every call of the session. The permission set is assigned only for the window and removed at teardown. |
| Residual risk | A mistake or a compromised operator session could change anything in the account during the window. Acceptable for a personal lab account holding no other workloads. |
| Removal plan | After the first real apply and destroy, derive a deployer policy from the CloudTrail record of that session, add a permission boundary on the roles it creates, and limit `iam:PassRole` to the two BlueForge roles with `iam:PassedToService`. |
| Owner | Project owner |
| Review by | Before any second deployment, or 2027-01-31 |

## EXC-004: three service grants without a source condition

| | |
|---|---|
| Control | Confused-deputy protection (`aws:SourceArn` / `aws:SourceAccount`) on service-principal grants |
| Rule | Three statements have no source condition: (1) `alerts.tf` `PublishFromEventBridge` lets `events.amazonaws.com` publish to the alert topic; (2) `kms.tf` `EventBridgePublish` lets `events.amazonaws.com` use the lab key (`kms:GenerateDataKey*`, `kms:Decrypt`) for that encrypted topic; (3) `kms.tf` `CloudTrailDecryptTrail` lets `cloudtrail.amazonaws.com` call `kms:Decrypt` on the lab key. Every other service grant in the lab carries a condition. |
| Reason | All three are the forms AWS documents. The EventBridge User Guide's SNS example has no condition, and its earlier edition states "You can't use Condition blocks in Amazon SNS topic policies for EventBridge". The SNS Developer Guide states that `aws:SourceAccount`, `aws:SourceArn` and `aws:SourceOrgID` are not supported in the key policy for EventBridge publishing to an encrypted topic. The CloudTrail User Guide requires `kms:Decrypt` for a trail whose existing bucket uses an S3 Bucket Key and shows the statement unconditioned. A condition the services do not send would silently stop alert delivery or trail updates. |
| Compensating controls | The key is used only for this lab's resources; a grant to a service principal lets that service act for a caller only where a resource policy also admits the caller. The trail bucket policy admits only this trail, and its objects are not readable by another account, so a foreign CloudTrail decrypt grant gives access to no ciphertext. The plan gate checks every rendered key and resource policy against an allowlist of service principals and the account's own root. Drill C checks that the real alert arrives. |
| Residual risk | Another account's EventBridge rule could publish spurious messages to the alert topic if it learned the topic ARN, using the key grant to encrypt them (alert noise, no data exposure). |
| Removal plan | Add the conditions if AWS documents them for these integrations, and confirm with drill C that the alert still arrives. |
| Owner | Project owner |
| Review by | Before any second deployment, or 2027-01-31 |
