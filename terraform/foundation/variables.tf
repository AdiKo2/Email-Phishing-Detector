# The app stack reads region and project_name from this stack's outputs,
# so they are set here only.

variable "region" {
  description = "AWS region for both stacks."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix for resource names and the Project tag."
  type        = string
  default     = "phishing-detector"

  validation {
    # The load balancer name (32 characters at most) is the tightest limit.
    condition     = can(regex("^[a-z][a-z0-9-]{1,26}[a-z0-9]$", var.project_name)) && !can(regex("--|^aws|^ssm", var.project_name))
    error_message = "Use 3-28 lowercase letters, digits and single hyphens, not starting with aws or ssm."
  }
}

variable "vpc_cidr" {
  description = "Address range of the VPC."
  type        = string
  default     = "10.0.0.0/16"
}

variable "public_subnet_cidrs" {
  description = "One public subnet per Availability Zone: load balancer and app instances."
  type        = list(string)
  default     = ["10.0.0.0/24", "10.0.1.0/24"]
}

variable "db_subnet_cidrs" {
  description = "One private subnet per Availability Zone: the database."
  type        = list(string)
  default     = ["10.0.20.0/24", "10.0.21.0/24"]
}
