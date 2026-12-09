# Sender reputation cache on ElastiCache (Valkey): one small node, no replica,
# a budget trade-off like the single-AZ database. The app treats it as
# optional: if the cache is down, it reads from RDS.

# The cache security group. Like db-sg it has no rules here: the one rule it
# needs (6379 from the app instances) is created by the app stack.
resource "aws_security_group" "cache" {
  name        = "${var.project_name}-cache-sg"
  description = "Cache: Valkey from the app instances only"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${var.project_name}-cache-sg" }
}

# The cache lives in the private database subnets.
resource "aws_elasticache_subnet_group" "cache" {
  name       = "${var.project_name}-cache"
  subnet_ids = aws_subnet.db[*].id
}

resource "aws_elasticache_replication_group" "cache" {
  replication_group_id = "${var.project_name}-cache"
  description          = "Sender reputation cache"

  engine               = "valkey"
  engine_version       = "8.1"
  parameter_group_name = "default.valkey8"
  node_type            = "cache.t4g.micro"
  port                 = 6379

  # One node: no replica, no failover.
  num_cache_clusters         = 1
  automatic_failover_enabled = false
  multi_az_enabled           = false

  # TLS and encryption at rest. No AUTH token: the security group and TLS are
  # the protection, and only sender domains are cached.
  transit_encryption_enabled = true
  at_rest_encryption_enabled = true

  # Demo settings: no snapshots, and changes apply at once.
  snapshot_retention_limit = 0
  apply_immediately        = true

  subnet_group_name  = aws_elasticache_subnet_group.cache.name
  security_group_ids = [aws_security_group.cache.id]
}
