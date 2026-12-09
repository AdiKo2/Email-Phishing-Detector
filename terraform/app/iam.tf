# The role the instances run as. No access keys exist anywhere.

resource "aws_iam_role" "app" {
  name = "${local.name}-app"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_instance_profile" "app" {
  name = "${local.name}-app"
  role = aws_iam_role.app.name
}

# Session Manager: a shell without SSH, keys or an open port.
resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Everything else, each statement limited to the one thing it is for.
#
# No kms:Decrypt: the secret and the parameters are encrypted with the AWS
# managed keys (aws/secretsmanager, aws/ssm). Their key policies already allow
# principals in this account to decrypt through those services. A customer
# managed key would need an explicit kms:Decrypt here.
resource "aws_iam_role_policy" "app" {
  name = "app"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadDatabaseSecret"
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = local.foundation.db_secret_arn
      },
      {
        Sid      = "ReadHmacKey"
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = local.foundation.hmac_parameter_arn
      },
      {
        Sid      = "ReadAppPassword"
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = local.foundation.app_password_parameter_arn
      },
      {
        # AmazonSSMManagedInstanceCore allows reading every parameter in the
        # account. Session Manager does not need that, so take it back.
        Sid         = "DenyOtherParameters"
        Effect      = "Deny"
        Action      = ["ssm:GetParameter", "ssm:GetParameters"]
        NotResource = [local.foundation.hmac_parameter_arn, local.foundation.app_password_parameter_arn]
      },
      {
        Sid      = "DownloadAppCode"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.app.arn}/*"
      },

      # CloudWatch agent. Narrower than CloudWatchAgentServerPolicy: it cannot
      # create log groups, so it cannot bring one back after a destroy.
      {
        Sid      = "WriteAppLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = "${aws_cloudwatch_log_group.app.arn}:*"
      },
      {
        Sid       = "PublishAgentMetrics"
        Effect    = "Allow"
        Action    = "cloudwatch:PutMetricData"
        Resource  = "*" # this action has no resource-level permissions
        Condition = { StringEquals = { "cloudwatch:namespace" = "CWAgent" } }
      },
      {
        # The agent looks up which Auto Scaling Group it is in.
        Sid      = "FindOwnAsgName"
        Effect   = "Allow"
        Action   = "ec2:DescribeTags"
        Resource = "*" # this action has no resource-level permissions
      },
    ]
  })
}
