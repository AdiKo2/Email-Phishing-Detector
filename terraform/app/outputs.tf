output "alb_url" {
  description = "Open this once the instances are healthy (2-4 minutes after apply)."
  value       = "http://${aws_lb.app.dns_name}"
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
