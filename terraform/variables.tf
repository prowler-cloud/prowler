variable "cluster_name" {
  description = "EKS cluster that runs Prowler."
  type        = string
  default     = "ascending-s-api-cluster"
}

variable "eks_oidc_provider_arn" {
  type    = string
  default = ""
}

variable "eks_oidc_provider" {
  type    = string
  default = ""
}