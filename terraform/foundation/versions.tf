# The foundation stack: network, database, cache, the HMAC key and the app password.
# Created in advance and kept between work sessions.

terraform {
  required_version = "~> 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }

  # No backend block: state is a local file (terraform.tfstate, gitignored).
  # It contains the HMAC key, so treat it as a secret.
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = var.project_name
      Stack     = "foundation"
      ManagedBy = "terraform"
    }
  }
}
