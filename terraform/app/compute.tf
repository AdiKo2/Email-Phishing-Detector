# Two identical instances, one per Availability Zone, kept at two by an
# Auto Scaling Group that replaces any instance the load balancer finds unhealthy.

# Always the newest Amazon Linux 2023 image for ARM (t4g is ARM).
data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_launch_template" "app" {
  name_prefix   = "${local.name}-"
  image_id      = data.aws_ssm_parameter.al2023_arm64.insecure_value
  instance_type = "t4g.micro"

  update_default_version = true

  iam_instance_profile {
    arn = aws_iam_instance_profile.app.arn
  }

  # A public IP only for outbound traffic. Inbound is limited by app-sg.
  network_interfaces {
    associate_public_ip_address = true
    security_groups             = [aws_security_group.app.id]
    delete_on_termination       = true
  }

  # IMDSv2 only: instance credentials need a session token, which blocks the
  # usual server-side request forgery trick.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  block_device_mappings {
    device_name = "/dev/xvda" # the root volume on Amazon Linux 2023

    ebs {
      volume_type           = "gp3"
      encrypted             = true
      delete_on_termination = true
    }
  }

  # CPU metrics every minute instead of every five, so the demo graphs move.
  monitoring {
    enabled = true
  }

  user_data = base64encode(templatefile("${path.module}/user_data.sh.tftpl", {
    region                      = local.region
    bucket                      = aws_s3_bucket.app.id
    zip_key                     = aws_s3_object.app.key # contains the code's hash
    db_host                     = local.foundation.db_host
    db_port                     = local.foundation.db_port
    db_name                     = local.foundation.db_name
    db_secret_arn               = local.foundation.db_secret_arn
    hmac_parameter_name         = local.foundation.hmac_parameter_name
    app_password_parameter_name = local.foundation.app_password_parameter_name
    cache_url                   = local.foundation.cache_url
    cloudwatch_agent_cfg        = local.cloudwatch_agent_config
  }))

  # default_tags do not reach what the ASG launches, so tag it here.
  dynamic "tag_specifications" {
    for_each = ["instance", "volume", "network-interface"]

    content {
      resource_type = tag_specifications.value
      tags          = merge(local.tags, { Name = "${local.name}-app" })
    }
  }
}

resource "aws_autoscaling_group" "app" {
  name             = local.asg_name
  min_size         = 2
  max_size         = 2
  desired_capacity = 2

  vpc_zone_identifier = local.foundation.public_subnet_ids
  target_group_arns   = [aws_lb_target_group.app.arn]

  # "ELB": an instance that fails /health is replaced, not only a dead one.
  health_check_type = "ELB"
  # Boot (packages + pip install) takes 2-3 minutes; do not judge before 5.
  health_check_grace_period = 300

  launch_template {
    id      = aws_launch_template.app.id
    version = aws_launch_template.app.latest_version
  }

  # A new launch template version replaces the instances one at a time.
  instance_refresh {
    strategy = "Rolling"

    preferences {
      min_healthy_percentage = 50
      # Longer than the grace period, so a new instance that cannot start is
      # noticed before the refresh moves on to the last good one.
      instance_warmup = 360
    }
  }

  # default_tags do not apply to an ASG either.
  dynamic "tag" {
    for_each = local.tags

    content {
      key                 = tag.key
      value               = tag.value
      propagate_at_launch = false
    }
  }

  # Instances need all of this from their first minute. It also means destroy
  # removes the instances first, so nothing writes to the log group afterwards.
  depends_on = [
    aws_cloudwatch_log_group.app,
    aws_iam_role_policy.app,
    aws_iam_role_policy_attachment.ssm,
    aws_s3_object.app,
    aws_vpc_security_group_egress_rule.app_https,
    aws_vpc_security_group_egress_rule.app_to_db,
    aws_vpc_security_group_ingress_rule.app_from_alb,
    aws_vpc_security_group_ingress_rule.db_from_app,
  ]
}
