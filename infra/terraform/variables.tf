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
    condition     = length(var.allowed_https_cidrs) > 0 && alltrue([for c in var.allowed_https_cidrs : can(cidrhost(c, 0))])
    error_message = "Give at least one valid IPv4 CIDR."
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

variable "github_environment" {
  description = <<-EOT
    GitHub environment whose jobs may assume the verifier role. A job that
    declares an environment receives the OIDC subject
    repo:<owner>/<repo>:environment:<name> (not the ref form), so the trust
    policy matches that exact subject. Branch and reviewer restrictions are
    configured on the environment in GitHub.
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
