resource "aws_cloudwatch_log_group" "app" {
  for_each          = local.log_groups
  name              = each.value
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.lab.arn
}

# Metric filters come from the detection rule files. The local runner and
# CloudWatch therefore match the same events.
locals {
  metric_filters = {
    waf_blocked = {
      group   = "edge"
      pattern = local.det_waf.cloudwatch.filter_pattern
      metric  = local.det_waf.cloudwatch.metric_name
      # DET-WAF-001: any block in the window.
      threshold = local.det_waf.threshold
      period    = local.det_waf.window_seconds
      rule      = local.det_waf.id
    }
    authz_denied = {
      group     = "api"
      pattern   = local.det_app.cloudwatch.filter_pattern
      metric    = local.det_app.cloudwatch.metric_name
      threshold = local.det_app.threshold
      period    = local.det_app.window_seconds
      rule      = local.det_app.id
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "detection" {
  for_each       = local.metric_filters
  name           = "${local.name}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.app[each.value.group].name
  pattern        = each.value.pattern

  metric_transformation {
    name          = each.value.metric
    namespace     = "BlueForge"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "detection" {
  for_each            = local.metric_filters
  alarm_name          = "${local.name}-${each.value.rule}"
  alarm_description   = "${each.value.rule}: see the runbook named in detections/."
  namespace           = "BlueForge"
  metric_name         = each.value.metric
  statistic           = "Sum"
  period              = each.value.period
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.detection]
}
