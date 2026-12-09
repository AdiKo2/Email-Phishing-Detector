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

# The password for the app's login (user "admin"). Generated here, so nobody
# chooses it. The human reads it with:
#   terraform -chdir=terraform/foundation output -raw app_password
#
# It lives in this stack so it survives app teardowns: rebuilding the app must
# not change the password under people who already log in. It also ends up in
# the local state file, which is gitignored.

resource "random_password" "app_password" {
  length  = 24
  special = false
}

resource "aws_ssm_parameter" "app_password" {
  name        = "/${var.project_name}/app-password"
  description = "Password for the app login (user admin)"
  type        = "SecureString" # encrypted with the AWS managed key aws/ssm
  value       = random_password.app_password.result
}
