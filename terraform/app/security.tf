# Who may talk to whom:
#   CloudFront --80--> alb-sg --8000--> app-sg --5432--> db-sg
#                                               \--6379--> cache-sg
# No SSH anywhere: shells go through SSM Session Manager.
#
# The groups have no inline rules. Each rule is its own resource, because the
# groups refer to each other.

resource "aws_security_group" "alb" {
  name        = "${local.name}-alb-sg"
  description = "Load balancer: HTTP from CloudFront only"
  vpc_id      = local.foundation.vpc_id

  tags = { Name = "${local.name}-alb-sg" }
}

resource "aws_security_group" "app" {
  name        = "${local.name}-app-sg"
  description = "App instances: traffic from the load balancer only"
  vpc_id      = local.foundation.vpc_id

  tags = { Name = "${local.name}-app-sg" }
}

# --- Load balancer -----------------------------------------------------------

data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}

# Only CloudFront's servers reach the load balancer. One rule: the prefix list
# counts as about 55 against the security group rule quota of 60.
resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTP from CloudFront"
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront.id
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Requests and health checks to the app"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 8000
  to_port                      = 8000
}

# --- App instances -----------------------------------------------------------

# The instances have public IPs, so this is what keeps them private:
# the only way in is from the load balancer.
resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  description                  = "App port from the load balancer only"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 8000
  to_port                      = 8000
}

resource "aws_vpc_security_group_egress_rule" "app_https" {
  security_group_id = aws_security_group.app.id
  description       = "HTTPS to AWS APIs, S3, dnf and PyPI"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "app_to_db" {
  security_group_id            = aws_security_group.app.id
  description                  = "PostgreSQL to the database"
  referenced_security_group_id = local.foundation.db_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_egress_rule" "app_to_cache" {
  security_group_id            = aws_security_group.app.id
  description                  = "Valkey to the cache"
  referenced_security_group_id = local.foundation.cache_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
}

# --- Database ----------------------------------------------------------------

# db-sg belongs to the foundation stack, but this rule lives here so it is
# created and destroyed together with app-sg.
resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = local.foundation.db_security_group_id
  description                  = "PostgreSQL from the app instances only"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

# --- Cache -------------------------------------------------------------------

# Same as db-sg: cache-sg belongs to the foundation stack, the rule lives here.
resource "aws_vpc_security_group_ingress_rule" "cache_from_app" {
  security_group_id            = local.foundation.cache_security_group_id
  description                  = "Valkey from the app instances only"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
}
