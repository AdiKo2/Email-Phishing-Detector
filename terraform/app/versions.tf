# The app stack: CloudFront, load balancer, instances and monitoring.
# Created live in the demo and destroyed after each session.

terraform {
  required_version = "~> 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }

  # No backend block: state is a local file (terraform.tfstate, gitignored).
}

provider "aws" {
  region = local.region

  default_tags {
    tags = local.tags
  }
}
