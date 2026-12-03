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
  # One committed file names the only GitHub identity the role trusts; the
  # claims-only run of cloud-verify.yml checks a real token against the same
  # file before any role exists.
  github = jsondecode(file("${path.module}/github-oidc.json"))
  # Default immutable subject of a job that uses no GitHub environment
  # (environments are not available for this private repository's plan):
  # repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:REF.
  github_oidc_subject = format("repo:%s@%s/%s@%s:ref:%s",
    split("/", local.github.repository)[0], local.github.owner_id,
    split("/", local.github.repository)[1], local.github.repository_id,
  local.github.ref)
  # Built from the account, not taken from the provider resource, so the
  # role's trust policy is fully known in the plan and blueforge plan-review
  # can compare it with github-oidc.json before apply.
  github_oidc_arn = "arn:${local.partition}:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "verifier_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.github_oidc_arn]
    }
    # Every condition is an exact StringEquals on a claim AWS supports as a
    # condition key for GitHub; a missing claim never matches (fail closed).
    # Together they replace a GitHub environment with a required reviewer,
    # which this repository cannot have: one repository and owner by numeric
    # ID, one branch, one workflow file at that branch, and one person who
    # dispatched the run. cloud-verify.yml has no workflow_call trigger, so no
    # other workflow can run it and present its job_workflow_ref.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.github_oidc_subject]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:repository_id"
      values   = [local.github.repository_id]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:repository_owner_id"
      values   = [local.github.owner_id]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:ref"
      values   = [local.github.ref]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:job_workflow_ref"
      values   = ["${local.github.repository}/${local.github.workflow_path}@${local.github.ref}"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:actor_id"
      values   = [local.github.actor_id]
    }
  }
}

resource "aws_iam_role" "verifier" {
  name                 = "${local.name}-verifier"
  assume_role_policy   = data.aws_iam_policy_document.verifier_assume.json
  max_session_duration = 3600
  # The trust names the provider by ARN; create the provider first.
  depends_on = [aws_iam_openid_connect_provider.github]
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
