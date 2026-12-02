data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  name       = "blueforge"
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  # Detection rules are the single source of truth for the CloudWatch and
  # EventBridge patterns; the runner evaluates the same files locally.
  det_waf   = yamldecode(file("${path.module}/../../detections/DET-WAF-001-waf-block.yaml"))
  det_app   = yamldecode(file("${path.module}/../../detections/DET-APP-001-authz-denial-burst.yaml"))
  det_cloud = yamldecode(file("${path.module}/../../detections/DET-CLOUD-001-security-group-change.yaml"))

  # One group per container. The edge writes its access log and the
  # ModSecurity JSON audit records to the same stream (stdout).
  log_groups = {
    edge = "/blueforge/edge"
    api  = "/blueforge/api"
    db   = "/blueforge/db"
  }
}
