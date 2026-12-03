data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "workload" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.edge.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.runtime.name
  monitoring                  = false

  # No key pair: administration is through SSM Session Manager only.

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    http_endpoint               = "enabled"
  }

  credit_specification {
    cpu_credits = "standard"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    encrypted             = true
    delete_on_termination = true
    # Explicit, so a volume left behind is found by the post-destroy check.
    tags = { Name = "${local.name}-root", Project = "blueforge", ExpiresOn = var.expires_on }
  }

  tags = { Name = "${local.name}-workload" }

  lifecycle {
    # A new AMI release must not replace the host in the middle of the lab.
    ignore_changes = [ami]
  }
}
