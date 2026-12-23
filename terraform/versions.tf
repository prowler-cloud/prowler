terraform {
  required_version = ">= 1.2.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.55.0"
    }
    # helm 3.x changed the kubernetes and registry blocks in providers.tf to
    # arguments. Stay on 2.x until providers.tf is migrated.
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.17"
    }
  }
}