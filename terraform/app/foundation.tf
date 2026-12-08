# Read the foundation stack's outputs from its local state file.
# Apply foundation first, and destroy it last.

data "terraform_remote_state" "foundation" {
  backend = "local"

  config = {
    path = "${path.module}/../foundation/terraform.tfstate"
  }
}

locals {
  foundation = data.terraform_remote_state.foundation.outputs

  # Taken from foundation so the two stacks cannot disagree.
  region = local.foundation.region
  name   = local.foundation.project_name

  tags = {
    Project   = local.name
    Stack     = "app"
    ManagedBy = "terraform"
  }
}
