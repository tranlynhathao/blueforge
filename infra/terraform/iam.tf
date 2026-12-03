# Three identities, each with one job:
#   admin    - the operator's existing non-root identity; not managed here.
#   runtime  - the EC2 instance: SSM agent, log delivery, Ansible transfer bucket.
#   verifier - GitHub Actions via OIDC: read-only cloud control verification.

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "runtime" {
  name               = "${local.name}-runtime"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "runtime_ssm" {
  role       = aws_iam_role.runtime.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "runtime" {
  statement {
    sid       = "ShipContainerLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = [for g in aws_cloudwatch_log_group.app : "${g.arn}:*"]
  }

  statement {
    sid       = "AnsibleTransferBucket"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.transfer.arn}/*"]
  }

  statement {
    sid       = "AnsibleTransferBucketList"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.transfer.arn]
  }

  # AmazonSSMManagedInstanceCore allows ssm:GetParameter(s) on every
  # parameter in the account. The workload reads none, so deny it outright.
  statement {
    sid       = "NoParameterStoreReads"
    effect    = "Deny"
    actions   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"]
    resources = ["*"]
  }

  statement {
    sid       = "TransferBucketKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.lab.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "runtime" {
  name   = "logs-and-transfer"
  role   = aws_iam_role.runtime.id
  policy = data.aws_iam_policy_document.runtime.json
}

resource "aws_iam_instance_profile" "runtime" {
  name = "${local.name}-runtime"
  role = aws_iam_role.runtime.name
}

# --- verifier (GitHub OIDC) -------------------------------------------------

resource "aws_iam_openid_connect_provider" "github" {
  count          = var.create_github_oidc_provider ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

locals {
  github_owner = split("/", var.github_repository)[0]
  github_name  = split("/", var.github_repository)[1]
  # Immutable subject (GitHub OIDC reference): the repo segment carries the
  # numeric owner and repository IDs; the rest follows the customized template
  # ["repo", "context", "job_workflow_ref"]. The exact value is checked against
  # a real token by the cloud-verify workflow's claims-only run before apply.
  github_oidc_subject = join(":", [
    "repo", "${local.github_owner}@${var.github_owner_id}/${local.github_name}@${var.github_repository_id}",
    "environment", var.github_environment,
    "job_workflow_ref", "${var.github_repository}/${var.github_workflow_path}@${var.github_ref}",
  ])
  github_oidc_arn = var.create_github_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "arn:${local.partition}:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "verifier_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.github_oidc_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Exact subject, no wildcards: one repository, one GitHub environment, one
    # workflow file at one ref. GitHub only puts job_workflow_ref into the
    # subject after the repository's OIDC subject template is customized
    # (docs/OWNER_ACTIONS.md); until then no token matches and the role cannot
    # be assumed (fail closed). The token's ref, environment and workflow are
    # bound only through this subject, so a token from another branch, another
    # workflow file or a job without the environment does not match.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.github_oidc_subject]
    }
  }
}

resource "aws_iam_role" "verifier" {
  name                 = "${local.name}-verifier"
  assume_role_policy   = data.aws_iam_policy_document.verifier_assume.json
  max_session_duration = 3600
}

# Read-only: everything the AWS controls need to observe, nothing that changes
# state. iam:SimulatePrincipalPolicy lets the verifier prove what the runtime
# role can NOT do without ever attempting it.
data "aws_iam_policy_document" "verifier" {
  statement {
    sid = "ObserveLab"
    actions = [
      "ec2:DescribeInstances",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSecurityGroupRules",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeVpcs",
      "ec2:DescribeSubnets",
      "ec2:DescribeVolumes",
      "ssm:DescribeInstanceInformation",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "cloudtrail:GetEventSelectors",
      "logs:DescribeLogGroups",
      "logs:DescribeMetricFilters",
      "cloudwatch:DescribeAlarms",
      "events:DescribeRule",
      "events:ListTargetsByRule",
      "sns:GetTopicAttributes",
      "sns:ListSubscriptionsByTopic",
    ]
    resources = ["*"]
  }

  # Metadata reads that support resource-level scoping stay on lab resources.
  statement {
    sid       = "ObserveLabKey"
    actions   = ["kms:DescribeKey", "kms:GetKeyRotationStatus"]
    resources = [aws_kms_key.lab.arn]
  }

  statement {
    sid = "ObserveLabBuckets"
    actions = [
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketPolicy",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketVersioning",
    ]
    resources = ["arn:${local.partition}:s3:::${local.name}-*"]
  }

  statement {
    sid       = "SimulateLabRoles"
    actions   = ["iam:SimulatePrincipalPolicy", "iam:GetRole", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies"]
    resources = [aws_iam_role.runtime.arn, "arn:${local.partition}:iam::${local.account_id}:role/${local.name}-verifier"]
  }

  statement {
    sid       = "ReadLabLogs"
    actions   = ["logs:FilterLogEvents", "logs:StartQuery", "logs:GetQueryResults"]
    resources = concat([for g in aws_cloudwatch_log_group.app : "${g.arn}:*"], ["${aws_cloudwatch_log_group.events.arn}:*"])
  }

  statement {
    sid       = "DecryptLabLogs"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.lab.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["logs.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "verifier" {
  name   = "read-only-verification"
  role   = aws_iam_role.verifier.id
  policy = data.aws_iam_policy_document.verifier.json
}
