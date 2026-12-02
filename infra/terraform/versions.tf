terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # State stays local and git-ignored (see docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md).
}

provider "aws" {
  region = var.region

  # Refuse to run against any account other than the one approved for the lab.
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      Project   = "blueforge"
      ExpiresOn = var.expires_on
      ManagedBy = "terraform"
    }
  }
}
