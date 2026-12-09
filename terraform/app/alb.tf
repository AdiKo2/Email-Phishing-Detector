# Load balancer in both public subnets: HTTP 80 -> app 8000. It is reachable
# only from CloudFront (security group) and answers 403 unless the request
# carries CloudFront's secret X-Origin-Verify header (see cdn.tf).
# HTTP only, because there is no domain for a certificate.

resource "aws_lb" "app" {
  name               = "${local.name}-alb"
  load_balancer_type = "application"
  internal           = false
  subnets            = local.foundation.public_subnet_ids
  security_groups    = [aws_security_group.alb.id]

  # Must stay below the app's --timeout-keep-alive (65s), or the load balancer
  # can reuse a connection the app just closed and answer 502.
  idle_timeout = 60

  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "app" {
  name     = "${local.name}-tg"
  port     = 8000
  protocol = "HTTP"
  vpc_id   = local.foundation.vpc_id

  # How long a leaving instance may finish in-flight requests (default 300s).
  deregistration_delay = 30

  # /health does not touch the database, so a database problem does not make
  # the ASG replace healthy instances over and over.
  health_check {
    path                = "/health"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  # Anything without the secret header is refused. The target group's health
  # check probes go to the targets directly, so this listener does not affect them.
  default_action {
    type = "fixed-response"

    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
  }
}

resource "aws_lb_listener_rule" "from_cloudfront" {
  listener_arn = aws_lb_listener.http.arn
  priority     = 1

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }

  condition {
    http_header {
      http_header_name = "X-Origin-Verify"
      values           = [random_password.origin_secret.result]
    }
  }
}
