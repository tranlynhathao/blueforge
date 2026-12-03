data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "lab" {
  cidr_block           = "10.42.0.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

# The default security group of the VPC carries no rules, so nothing that is
# launched without an explicit group gets connectivity.
resource "aws_default_security_group" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${local.name}-default-deny" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.42.0.0/26"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = false
  tags                    = { Name = "${local.name}-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "edge" {
  name        = "${local.name}-edge"
  description = "BlueForge edge: HTTPS from approved clients only, no SSH"
  vpc_id      = aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  for_each          = toset(var.allowed_https_cidrs)
  security_group_id = aws_security_group.edge.id
  description       = "HTTPS from approved client range"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = each.value
}

# Egress is limited to the ports the host needs for package updates, SSM,
# CloudWatch Logs and S3. Destinations are not limited because those services
# have no fixed address range in this design (no VPC endpoints, see the cost
# plan); this is exception EXC-002. There is no DNS rule: security groups
# cannot block DNS to the VPC resolver (VPC+2), which the host uses, so a UDP
# 53 rule would only add DNS to resolvers outside AWS.
resource "aws_vpc_security_group_egress_rule" "egress" {
  for_each = {
    https = { proto = "tcp", port = 443 }
    http  = { proto = "tcp", port = 80 }
  }
  security_group_id = aws_security_group.edge.id
  description       = "Outbound ${each.key}"
  ip_protocol       = each.value.proto
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = "0.0.0.0/0"
}

# Drill C target: a group with no rules that is attached to nothing. Changing
# it produces the CloudTrail event DET-CLOUD-001 watches for without exposing
# any workload.
resource "aws_security_group" "canary" {
  name        = "${local.name}-canary"
  description = "Detection drill target. Never attach to an instance."
  vpc_id      = aws_vpc.lab.id
  tags        = { Purpose = "detection-drill" }

  lifecycle {
    # The drill adds and removes a rule; Terraform must not fight it mid-drill.
    ignore_changes = [ingress, egress]
  }
}
