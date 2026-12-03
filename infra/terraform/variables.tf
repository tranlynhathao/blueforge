variable "account_id" {
  description = "AWS account ID approved for the lab. Terraform refuses any other account."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "Region approved in the cost plan."
  type        = string
  default     = "ap-southeast-1"
}

variable "allowed_https_cidrs" {
  description = "Client CIDRs allowed to reach TCP 443. No default: an Internet-wide rule must be an explicit decision."
  type        = list(string)
  validation {
    condition     = length(var.allowed_https_cidrs) > 0 && alltrue([for c in var.allowed_https_cidrs : can(cidrhost(c, 0)) && !endswith(c, "/0")])
    error_message = "Give at least one valid IPv4 CIDR; an Internet-wide /0 is refused."
  }
}

variable "alert_email" {
  description = "Address subscribed to the alert topic. Passed at apply time, never committed."
  type        = string
  sensitive   = true
}

variable "github_repository" {
  description = "owner/name of the repository whose workflows may assume the verifier role."
  type        = string
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "Use the form owner/name."
  }
}

variable "github_owner_id" {
  description = <<-EOT
    Numeric ID of the repository owner (gh api repos/OWNER/REPO --jq .owner.id).
    Repositories created after 2026-07-15 get immutable OIDC subjects of the
    form repo:OWNER@OWNER-ID/REPO@REPO-ID:..., so a name-only subject never matches.
  EOT
  type        = string
  validation {
    condition     = can(regex("^[0-9]{1,20}$", var.github_owner_id))
    error_message = "Numeric owner ID."
  }
}

variable "github_repository_id" {
  description = "Numeric repository ID (gh api repos/OWNER/REPO --jq .id)."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{1,20}$", var.github_repository_id))
    error_message = "Numeric repository ID."
  }
}

variable "github_environment" {
  description = <<-EOT
    GitHub environment whose jobs may assume the verifier role. Branch and
    reviewer restrictions are also configured on the environment in GitHub,
    but the trust policy does not rely on them: the subject also pins the
    workflow file and ref (see github_workflow_path, github_ref).
  EOT
  type        = string
  default     = "aws-lab"
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]{1,64}$", var.github_environment))
    error_message = "Invalid environment name."
  }
}

variable "create_github_oidc_provider" {
  description = "Set false if the account already has the token.actions.githubusercontent.com provider."
  type        = bool
  default     = true
}

variable "instance_type" {
  description = "x86-64 instance type. t3a.small is the priced default; t3.small is the fallback."
  type        = string
  default     = "t3a.small"
  validation {
    condition     = contains(["t3a.small", "t3.small"], var.instance_type)
    error_message = "Only the instance types priced in the cost plan are allowed."
  }
}

variable "log_retention_days" {
  type    = number
  default = 14
}

variable "expires_on" {
  description = "Teardown date, applied as a tag to every resource."
  type        = string
  default     = "2026-12-13"
}

variable "github_workflow_path" {
  description = "Workflow file allowed to assume the verifier role."
  type        = string
  default     = ".github/workflows/cloud-verify.yml"
  validation {
    condition     = can(regex("^\\.github/workflows/[A-Za-z0-9_.-]+\\.ya?ml$", var.github_workflow_path))
    error_message = "Must be a workflow file under .github/workflows/."
  }
}

variable "github_ref" {
  description = "Git ref the workflow must run from."
  type        = string
  default     = "refs/heads/main"
  validation {
    condition     = can(regex("^refs/heads/[A-Za-z0-9_./-]+$", var.github_ref))
    error_message = "Must be a branch ref."
  }
}
