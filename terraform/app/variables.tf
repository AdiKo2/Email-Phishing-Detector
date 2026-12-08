# region and project_name come from the foundation stack (see foundation.tf).

variable "alarm_email" {
  description = "Address to email when an alarm fires. Empty means no email. AWS sends a confirmation link first."
  type        = string
  default     = ""
}
