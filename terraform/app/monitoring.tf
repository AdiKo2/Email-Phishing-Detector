# Logs, host metrics, one dashboard and three alarms.

locals {
  asg_name       = "${local.name}-asg"
  log_group_name = "/${local.name}/app"

  # What the CloudWatch agent on each instance collects. EC2 does not report
  # memory or disk usage by itself.
  # ($$ writes a literal $: the agent fills these two in, not Terraform.)
  cloudwatch_agent_config = jsonencode({
    agent = { metrics_collection_interval = 60 }

    metrics = {
      namespace = "CWAgent"
      append_dimensions = {
        AutoScalingGroupName = "$${aws:AutoScalingGroupName}"
        InstanceId           = "$${aws:InstanceId}"
      }
      # Also publish every metric with just these two dimensions, which is
      # what the dashboard searches for.
      aggregation_dimensions = [["AutoScalingGroupName", "InstanceId"]]
      metrics_collected = {
        mem  = { measurement = ["mem_used_percent"] }
        disk = { measurement = ["used_percent"], resources = ["/"] }
      }
    }

    logs = {
      logs_collected = {
        files = {
          collect_list = [{
            file_path       = "/var/log/phishing-detector/app.log"
            log_group_name  = local.log_group_name
            log_stream_name = "{instance_id}" # one stream per instance
          }]
        }
      }
    }
  })
}

# The app logs scan ids only, never addresses, subjects or email content.
resource "aws_cloudwatch_log_group" "app" {
  name              = local.log_group_name
  retention_in_days = 7
}

# --- Alarms ------------------------------------------------------------------

# Email is optional: with no alarm_email the alarms only change state.
resource "aws_sns_topic" "alarms" {
  count = var.alarm_email == "" ? 0 : 1
  name  = "${local.name}-alarms"
}

resource "aws_sns_topic_subscription" "alarm_email" {
  count     = var.alarm_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alarms[0].arn
  protocol  = "email"
  endpoint  = var.alarm_email # must be confirmed from the email AWS sends
}

locals {
  alarm_actions = aws_sns_topic.alarms[*].arn
}

resource "aws_cloudwatch_metric_alarm" "unhealthy_hosts" {
  alarm_name        = "${local.name}-unhealthy-hosts"
  alarm_description = "The load balancer sees an instance failing /health."

  namespace   = "AWS/ApplicationELB"
  metric_name = "UnHealthyHostCount"
  dimensions = {
    LoadBalancer = aws_lb.app.arn_suffix
    TargetGroup  = aws_lb_target_group.app.arn_suffix
  }

  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  alarm_actions = local.alarm_actions
  ok_actions    = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "target_5xx" {
  alarm_name        = "${local.name}-target-5xx"
  alarm_description = "The app returned more than 5 server errors in a minute."

  namespace   = "AWS/ApplicationELB"
  metric_name = "HTTPCode_Target_5XX_Count"
  dimensions = {
    LoadBalancer = aws_lb.app.arn_suffix
  }

  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching" # no errors means no data points

  alarm_actions = local.alarm_actions
  ok_actions    = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "high_cpu" {
  alarm_name        = "${local.name}-high-cpu"
  alarm_description = "An app instance has been above 80% CPU for 5 minutes."

  namespace   = "AWS/EC2"
  metric_name = "CPUUtilization"
  dimensions = {
    AutoScalingGroupName = aws_autoscaling_group.app.name
  }

  statistic           = "Maximum" # the busiest instance, not the average
  period              = 60
  evaluation_periods  = 5 # long enough to ignore the install at boot
  threshold           = 80
  comparison_operator = "GreaterThanThreshold"

  alarm_actions = local.alarm_actions
  ok_actions    = local.alarm_actions
}

# --- Dashboard ---------------------------------------------------------------

locals {
  alb_dimension   = ["LoadBalancer", aws_lb.app.arn_suffix]
  tg_dimension    = ["TargetGroup", aws_lb_target_group.app.arn_suffix]
  db_dimension    = ["DBInstanceIdentifier", local.foundation.db_instance_identifier]
  cache_dimension = ["CacheClusterId", local.foundation.cache_cluster_id]

  # SEARCH expressions draw one line per instance, including replacements,
  # without Terraform knowing any instance id. The two EC2 searches cover every
  # instance in the region, which in this account means only ours.
  agent_search = "{CWAgent,AutoScalingGroupName,InstanceId} AutoScalingGroupName=\"${local.asg_name}\""

  # Every metric widget has the same size and style; only these differ.
  metric_widgets = [
    {
      title = "Healthy and unhealthy instances (ALB view)"
      stat  = "Maximum"
      metrics = [
        concat(["AWS/ApplicationELB", "HealthyHostCount"], local.tg_dimension, local.alb_dimension),
        concat(["AWS/ApplicationELB", "UnHealthyHostCount"], local.tg_dimension, local.alb_dimension),
      ]
    },
    {
      title = "EC2 status checks failed (0 is good)"
      stat  = "Maximum"
      metrics = [
        [{ expression = "SEARCH('{AWS/EC2,InstanceId} MetricName=\"StatusCheckFailed\"', 'Maximum', 60)", id = "status" }],
      ]
    },
    {
      title = "CPU per instance (%)"
      stat  = "Average"
      metrics = [
        [{ expression = "SEARCH('{AWS/EC2,InstanceId} MetricName=\"CPUUtilization\"', 'Average', 60)", id = "cpu" }],
      ]
    },
    {
      title = "Memory used per instance (%)"
      stat  = "Average"
      metrics = [
        [{ expression = "SEARCH('${local.agent_search} MetricName=\"mem_used_percent\"', 'Average', 60)", id = "memory" }],
      ]
    },
    {
      title = "Root disk used per instance (%)"
      stat  = "Average"
      metrics = [
        [{ expression = "SEARCH('${local.agent_search} MetricName=\"disk_used_percent\"', 'Average', 60)", id = "disk" }],
      ]
    },
    {
      title = "Requests reaching the load balancer"
      stat  = "Sum"
      metrics = [
        concat(["AWS/ApplicationELB", "RequestCount"], local.alb_dimension),
      ]
    },
    {
      title = "Succeeding or failing (responses per minute)"
      stat  = "Sum"
      metrics = [
        concat(["AWS/ApplicationELB", "HTTPCode_Target_2XX_Count"], local.alb_dimension),
        concat(["AWS/ApplicationELB", "HTTPCode_Target_4XX_Count"], local.alb_dimension),
        concat(["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count"], local.alb_dimension),
        # Errors made by the load balancer itself, e.g. no healthy instance.
        concat(["AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count"], local.alb_dimension),
      ]
    },
    {
      title = "Response time (seconds)"
      stat  = "Average"
      metrics = [
        concat(["AWS/ApplicationELB", "TargetResponseTime"], local.alb_dimension),
        concat(["AWS/ApplicationELB", "TargetResponseTime"], local.alb_dimension, [{ stat = "p95", label = "p95" }]),
      ]
    },
    {
      title = "RDS CPU (%)"
      stat  = "Average"
      metrics = [
        concat(["AWS/RDS", "CPUUtilization"], local.db_dimension),
      ]
    },
    {
      title = "RDS connections"
      stat  = "Maximum"
      metrics = [
        concat(["AWS/RDS", "DatabaseConnections"], local.db_dimension),
      ]
    },
    {
      title = "Cache hits and misses"
      stat  = "Sum"
      metrics = [
        concat(["AWS/ElastiCache", "CacheHits"], local.cache_dimension),
        concat(["AWS/ElastiCache", "CacheMisses"], local.cache_dimension),
      ]
    },
    {
      title = "Cache CPU (%)"
      stat  = "Average"
      metrics = [
        concat(["AWS/ElastiCache", "EngineCPUUtilization"], local.cache_dimension),
      ]
    },
    {
      title = "Cache memory used (%)"
      stat  = "Average"
      metrics = [
        concat(["AWS/ElastiCache", "DatabaseMemoryUsagePercentage"], local.cache_dimension),
      ]
    },
    {
      title = "Cache connections"
      stat  = "Maximum"
      metrics = [
        concat(["AWS/ElastiCache", "CurrConnections"], local.cache_dimension),
      ]
    },
    {
      # CloudFront publishes its metrics in us-east-1, whatever the stack region.
      title  = "CloudFront (requests and error rates)"
      region = "us-east-1"
      stat   = "Average"
      metrics = [
        ["AWS/CloudFront", "Requests", "DistributionId", aws_cloudfront_distribution.app.id, "Region", "Global", { stat = "Sum" }],
        ["AWS/CloudFront", "4xxErrorRate", "DistributionId", aws_cloudfront_distribution.app.id, "Region", "Global"],
        ["AWS/CloudFront", "5xxErrorRate", "DistributionId", aws_cloudfront_distribution.app.id, "Region", "Global"],
      ]
    },
  ]
}

locals {
  # The alarm and log widgets go below the metric rows.
  metric_rows = ceil(length(local.metric_widgets) / 2)
}

resource "aws_cloudwatch_dashboard" "app" {
  dashboard_name = local.name

  dashboard_body = jsonencode({
    widgets = concat(
      # Two metric widgets per row (the grid is 24 wide).
      [for i, widget in local.metric_widgets : {
        type   = "metric"
        x      = (i % 2) * 12
        y      = floor(i / 2) * 6
        width  = 12
        height = 6
        properties = {
          title   = widget.title
          region  = lookup(widget, "region", local.region)
          view    = "timeSeries"
          period  = 60
          stat    = widget.stat
          metrics = widget.metrics
        }
      }],
      [
        {
          type   = "alarm"
          x      = 0
          y      = local.metric_rows * 6
          width  = 24
          height = 3
          properties = {
            title = "Alarms"
            alarms = [
              aws_cloudwatch_metric_alarm.unhealthy_hosts.arn,
              aws_cloudwatch_metric_alarm.target_5xx.arn,
              aws_cloudwatch_metric_alarm.high_cpu.arn,
            ]
          }
        },
        {
          type   = "log"
          x      = 0
          y      = local.metric_rows * 6 + 3
          width  = 24
          height = 8
          properties = {
            title  = "App log, newest first (health checks hidden)"
            region = local.region
            query  = "SOURCE '${local.log_group_name}' | fields @timestamp, @logStream, @message | filter @message not like 'GET /health' | sort @timestamp desc | limit 100"
          }
        },
      ]
    )
  })
}
