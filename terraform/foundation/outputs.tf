# Everything the app stack needs. Names and addresses only, no secret values.

output "region" {
  value = var.region
}

output "project_name" {
  value = var.project_name
}

output "vpc_id" {
  value = aws_vpc.main.id
}

output "public_subnet_ids" {
  value = aws_subnet.public[*].id

  # Instances need the internet route as soon as they boot.
  depends_on = [aws_route_table_association.public]
}

output "db_security_group_id" {
  value = aws_security_group.db.id
}

output "db_instance_identifier" {
  value = aws_db_instance.main.identifier
}

output "db_host" {
  value = aws_db_instance.main.address
}

output "db_port" {
  value = aws_db_instance.main.port
}

output "db_name" {
  value = aws_db_instance.main.db_name
}

output "db_secret_arn" {
  description = "ARN of the secret RDS manages (username and password)."
  value       = aws_db_instance.main.master_user_secret[0].secret_arn
}

output "hmac_parameter_name" {
  value = aws_ssm_parameter.recipient_hmac_key.name
}

output "hmac_parameter_arn" {
  value = aws_ssm_parameter.recipient_hmac_key.arn
}

output "cache_url" {
  description = "Where the app finds the cache (TLS)."
  value       = "rediss://${aws_elasticache_replication_group.cache.primary_endpoint_address}:6379"
}

output "cache_security_group_id" {
  value = aws_security_group.cache.id
}

output "cache_cluster_id" {
  description = "The CacheClusterId of the single node, for CloudWatch metrics."
  value       = one(aws_elasticache_replication_group.cache.member_clusters)
}
