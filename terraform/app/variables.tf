# region and project_name come from the foundation stack (see foundation.tf).

variable "alarm_email" {
  description = "Address to email when an alarm fires. Empty means no email. AWS sends a confirmation link first."
  type        = string
  default     = ""
}

variable "allowed_cidrs" {
  description = "Addresses allowed to reach the load balancer, such as [\"203.0.113.7/32\"] for one IP. Find yours with: curl https://checkip.amazonaws.com"
  type        = list(string)

  validation {
    condition     = length(var.allowed_cidrs) > 0 && alltrue([for c in var.allowed_cidrs : can(cidrhost(c, 0)) && !endswith(c, "/0")])
    error_message = "Give at least one IPv4 CIDR, such as 203.0.113.7/32. 0.0.0.0/0 (the whole internet) is not allowed."
  }
}
