# The key the app uses to hash recipient addresses (HMAC-SHA256).
# Generated here, so nobody chooses or types it. It does end up in the local
# state file, which is gitignored.
#
# It lives in this stack so it survives app teardowns: a new key would make the
# recipient hashes already in the database impossible to compare.

resource "random_password" "recipient_hmac_key" {
  length  = 64
  special = false
}

resource "aws_ssm_parameter" "recipient_hmac_key" {
  name        = "/${var.project_name}/recipient-hmac-key"
  description = "HMAC key for recipient_hash"
  type        = "SecureString" # encrypted with the AWS managed key aws/ssm
  value       = random_password.recipient_hmac_key.result
}
