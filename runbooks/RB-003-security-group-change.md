# RB-003: Security group rule changed (DET-CLOUD-001)

**Status.** Written for the AWS stage. The EventBridge rule is defined in
`detections/DET-CLOUD-001-security-group-change.yaml`; the drill
(`blueforge drill --scenario cloud-change`) is **NOT_TESTED** until an AWS lab
account is authorized.

**Trigger.** CloudTrail management event `AuthorizeSecurityGroupIngress`,
`AuthorizeSecurityGroupEgress`, `RevokeSecurityGroup*` or
`ModifySecurityGroupRules`, delivered by EventBridge. Severity high: in this
lab only Terraform (the CI deployment role) may change security groups.

1. **Who.** `detail.userIdentity` (ARN, `sessionContext.sessionIssuer`,
   source IP, user agent). Expected identity: the GitHub OIDC deploy role
   during a pipeline run. Anything else is unexpected.
2. **What.** `detail.requestParameters`: group ID, protocol, port range,
   CIDR. A rule opening 22, 5432 or any port to `0.0.0.0/0` is critical.
3. **Is it attached?** `aws ec2 describe-network-interfaces --filters
   Name=group-id,Values=<sg>` — a change to the canary group (no attachments)
   is the drill.
4. **Contain.** Revoke the added rule (`aws ec2 revoke-security-group-ingress
   --group-id <sg> --security-group-rule-ids <id>`), then run
   `terraform plan -detailed-exitcode`: exit code 0 means the group matches
   code again.
5. **Investigate the identity.** If not the pipeline: list the identity's
   other CloudTrail events in the window; disable its access keys or revoke
   role sessions.
6. **Verify.** External scan (NET-103 in the AWS environment) shows only 443, and NET-101 confirms the security groups match the approved rules.
7. **Close.** Record event ID, identity, time to detect (event time → alert
   time), time to revert, and the verification run ID.
