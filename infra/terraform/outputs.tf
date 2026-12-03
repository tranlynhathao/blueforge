output "instance_id" {
  value = aws_instance.workload.id
}

output "public_ip" {
  value = aws_instance.workload.public_ip
}

output "edge_security_group_id" {
  value = aws_security_group.edge.id
}

output "canary_security_group_id" {
  value = aws_security_group.canary.id
}

output "runtime_role_arn" {
  value = aws_iam_role.runtime.arn
}

output "verifier_role_arn" {
  value = aws_iam_role.verifier.arn
}

output "trail_name" {
  value = aws_cloudtrail.lab.name
}

output "log_groups" {
  value = { for k, g in aws_cloudwatch_log_group.app : k => g.name }
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "ansible_transfer_bucket" {
  value = aws_s3_bucket.transfer.id
}

output "drill_alert_queue_url" {
  value = aws_sqs_queue.drill_alerts.url
}

output "events_log_group" {
  value = aws_cloudwatch_log_group.events.name
}
