# One customer managed key for the lab's data at rest: CloudTrail files, the
# trail bucket, log groups and the alert topic. AWS managed keys cannot be
# used here because EventBridge and CloudWatch alarms can only publish to an
# encrypted topic whose key policy grants them access.
resource "aws_kms_key" "lab" {
  description             = "BlueForge lab data at rest"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "lab" {
  name          = "alias/${local.name}"
  target_key_id = aws_kms_key.lab.key_id
}

data "aws_iam_policy_document" "kms" {
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid       = "CloudTrailEncryptLogs"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:cloudtrail:${var.region}:${local.account_id}:trail/${local.name}"]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"]
    }
  }

  # DescribeKey carries no encryption context, so it needs its own statement
  # with only the trail condition (CloudTrail User Guide, "Configure AWS KMS
  # key policies for CloudTrail").
  statement {
    sid       = "CloudTrailDescribeKey"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:cloudtrail:${var.region}:${local.account_id}:trail/${local.name}"]
    }
  }

  # The trail bucket uses an S3 Bucket Key and exists before the trail, so
  # CloudTrail needs kms:Decrypt to create or update the trail (AWS CloudTrail
  # User Guide, "Configure AWS KMS key policies for CloudTrail"). The statement
  # follows the documented form, which has no condition. Residual risk: EXC-004.
  statement {
    sid       = "CloudTrailDecryptTrail"
    actions   = ["kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }

  statement {
    sid       = "CloudWatchLogsEncrypt"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:/blueforge/*"]
    }
  }

  # The SNS Developer Guide states that aws:SourceAccount, aws:SourceArn and
  # aws:SourceOrgID are not supported in the key policy for EventBridge
  # publishing to an encrypted topic, so this statement has no source
  # condition. Who may publish is restricted by the topic policy instead
  # (alerts.tf: only this account's lab rule and alarms).
  statement {
    sid       = "EventBridgePublish"
    actions   = ["kms:GenerateDataKey*", "kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }

  statement {
    sid       = "AlertPublishers"
    actions   = ["kms:GenerateDataKey*", "kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com", "sns.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}
