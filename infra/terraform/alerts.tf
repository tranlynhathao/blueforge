resource "aws_sns_topic" "alerts" {
  name              = "${local.name}-alerts"
  kms_master_key_id = aws_kms_key.lab.arn
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "aws_iam_policy_document" "alerts" {
  # EventBridge publishes with the topic policy statement documented in the
  # EventBridge User Guide ("Amazon SNS permissions"), which has no condition;
  # the earlier edition of that guide states "You can't use Condition blocks
  # in Amazon SNS topic policies for EventBridge". Residual risk: EXC-004.
  statement {
    sid       = "PublishFromEventBridge"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }

  statement {
    sid       = "PublishFromLabAlarms"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts.json
}

# DET-CLOUD-001: the pattern is read from the detection file.
resource "aws_cloudwatch_event_rule" "sg_change" {
  name          = "${local.name}-${lower(local.det_cloud.id)}"
  description   = local.det_cloud.title
  event_pattern = jsonencode(local.det_cloud.eventbridge_pattern)
}

resource "aws_cloudwatch_event_target" "sg_change" {
  rule = aws_cloudwatch_event_rule.sg_change.name
  arn  = aws_sns_topic.alerts.arn
}

# Second target: the matched events themselves, so the drill can measure when
# EventBridge delivered them (an e-mail inbox cannot be polled by the runner).
resource "aws_cloudwatch_log_group" "events" {
  name              = "/blueforge/events"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.lab.arn
}

data "aws_iam_policy_document" "events_to_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.events.arn}:*"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com", "delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.sg_change.arn]
    }
  }
}

resource "aws_cloudwatch_log_resource_policy" "events_to_logs" {
  policy_name     = "${local.name}-events-to-logs"
  policy_document = data.aws_iam_policy_document.events_to_logs.json
}

resource "aws_cloudwatch_event_target" "sg_change_log" {
  rule = aws_cloudwatch_event_rule.sg_change.name
  arn  = aws_cloudwatch_log_group.events.arn
}

# Drill subscription: proves SNS delivered the alert to a subscriber and lets
# the drill measure when. E-mail delivery is confirmed by the owner.
resource "aws_sqs_queue" "drill_alerts" {
  name                      = "${local.name}-drill-alerts"
  kms_master_key_id         = aws_kms_key.lab.arn
  message_retention_seconds = 86400
}

data "aws_iam_policy_document" "drill_alerts" {
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.drill_alerts.arn]
    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_sns_topic.alerts.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "drill_alerts" {
  queue_url = aws_sqs_queue.drill_alerts.id
  policy    = data.aws_iam_policy_document.drill_alerts.json
}

resource "aws_sns_topic_subscription" "drill_queue" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.drill_alerts.arn
}

# Transfer bucket for Ansible over SSM (the amazon.aws.aws_ssm connection
# copies modules through S3). Short-lived objects only.
resource "aws_s3_bucket" "transfer" {
  bucket_prefix = "${local.name}-ansible-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "transfer" {
  bucket                  = aws_s3_bucket.transfer.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "transfer" {
  bucket = aws_s3_bucket.transfer.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Deliberately unversioned: Ansible stages deployment secrets (database
# passwords, the lab TLS key) here through SSM, and a versioned bucket would
# keep a readable older copy after the transfer deletes the object. Objects
# also expire after one day.
resource "aws_s3_bucket_server_side_encryption_configuration" "transfer" {
  bucket = aws_s3_bucket.transfer.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.lab.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "transfer" {
  bucket = aws_s3_bucket.transfer.id
  rule {
    id     = "expire-transfers"
    status = "Enabled"
    filter {}
    expiration {
      days = 1
    }
    # Safety net: if the bucket was ever versioned, old versions still expire.
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
  }
}
