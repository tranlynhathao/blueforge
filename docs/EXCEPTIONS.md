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
