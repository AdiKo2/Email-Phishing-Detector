output "site_url" {
  description = "The site. Log in as admin with the password from the repo root: terraform -chdir=terraform/foundation output -raw app_password. The first load can take a few minutes after apply (CloudFront deploying, instances booting)."
  value       = "https://${aws_cloudfront_distribution.app.domain_name}"
}

output "dashboard_url" {
  value = "https://${local.region}.console.aws.amazon.com/cloudwatch/home?region=${local.region}#dashboards/dashboard/${aws_cloudwatch_dashboard.app.dashboard_name}"
}

output "log_group_name" {
  value = aws_cloudwatch_log_group.app.name
}

output "asg_name" {
  value = aws_autoscaling_group.app.name
}
