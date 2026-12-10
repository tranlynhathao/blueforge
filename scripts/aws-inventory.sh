#!/usr/bin/env bash
# Read-only inventory of the lab account in the lab region, taken before
# `terraform apply` and again after `terraform destroy`. The two files are
# compared line by line. After teardown the only expected difference is the
# lab's KMS key, which AWS keeps for the 7-day waiting period after deletion
# is scheduled (not billed); `blueforge aws-leftovers` confirms its state.
# Anything else that differs, in particular a resource that was there before
# and is gone, is investigated before the session is closed.
#
# Usage: scripts/aws-inventory.sh before|after
# Output: owner-notes/aws/inventory-<label>.txt (git-ignored: it names
# account resources). Uses AWS_PROFILE (default blueforge), never writes to AWS.
set -euo pipefail

label="${1:?usage: aws-inventory.sh before|after}"
profile="${AWS_PROFILE:-blueforge}"
region="${AWS_REGION:-ap-southeast-1}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out_dir="$root/owner-notes/aws"
out="$out_dir/inventory-$label.txt"
umask 077
mkdir -p "$out_dir"

aws_() { aws --profile "$profile" --region "$region" --output text "$@"; }
section() {
  local name="$1"; shift
  # one sorted line per item, prefixed with its section
  { aws_ "$@" || echo "ERROR listing $name"; } | tr '\t' '\n' | sed '/^$/d;/^None$/d' | sort -u | sed "s|^|$name |"
}

{
  echo "# inventory $label $(date -u +%Y-%m-%dT%H:%M:%SZ) region $region"
  section identity-type sts get-caller-identity --query 'Arn' |
    sed -E 's#arn:aws:sts::[0-9]+:assumed-role/([^/]+)/.*#assumed-role \1#; s#arn:aws:iam::[0-9]+:user/.*#iam-user#; s#arn:aws:iam::[0-9]+:root#ROOT#'
  section oidc-provider iam list-open-id-connect-providers --query 'OpenIDConnectProviderList[].Arn'
  section iam-role iam list-roles --query 'Roles[].RoleName'
  section vpc ec2 describe-vpcs --query 'Vpcs[].VpcId'
  section instance ec2 describe-instances --query 'Reservations[].Instances[?State.Name!=`terminated`].InstanceId[]'
  section volume ec2 describe-volumes --query 'Volumes[].VolumeId'
  section elastic-ip ec2 describe-addresses --query 'Addresses[].PublicIp'
  section security-group ec2 describe-security-groups --query 'SecurityGroups[].GroupId'
  section s3-bucket s3api list-buckets --query 'Buckets[].Name'
  section log-group logs describe-log-groups --query 'logGroups[].logGroupName'
  section kms-alias kms list-aliases --query 'Aliases[?TargetKeyId!=`null`].AliasName'
  section kms-key-tagged-blueforge resourcegroupstaggingapi get-resources --resource-type-filters kms:key \
    --tag-filters Key=Project,Values=blueforge --query 'ResourceTagMappingList[].ResourceARN'
  section sns-topic sns list-topics --query 'Topics[].TopicArn'
  section sqs-queue sqs list-queues --query 'QueueUrls'
  section trail cloudtrail describe-trails --query 'trailList[].Name'
  section event-rule events list-rules --query 'Rules[].Name'
  section alarm cloudwatch describe-alarms --query 'MetricAlarms[].AlarmName'
} > "$out"

echo "wrote $out ($(wc -l < "$out") lines)"
if [ "$label" = after ] && [ -f "$out_dir/inventory-before.txt" ]; then
  echo "difference from the pre-deployment inventory (lines starting < were there before, > are there now):"
  diff <(grep -v '^#' "$out_dir/inventory-before.txt") <(grep -v '^#' "$out") && echo "none" || true
fi
