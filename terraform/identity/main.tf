terraform {
  required_version = ">= 1.9, < 2.0"

  required_providers {
    keycloak = {
      source  = "keycloak/keycloak"
      version = "= 5.6.0"
    }
  }
}

variable "url" {
  type = string
}

variable "realm" {
  type = string
}

variable "group_id" {
  type = string
}

variable "members" {
  type = set(string)

  validation {
    condition     = alltrue([for user in var.members : user == "assistant"])
    error_message = "Only the assistant can belong to the procurement grants group."
  }
}

variable "role_ids" {
  type = set(string)
}

# The runner supplies a short-lived realm token via KEYCLOAK_ACCESS_TOKEN.
provider "keycloak" {
  url   = var.url
  realm = var.realm
}

resource "keycloak_group_memberships" "assistant" {
  realm_id = var.realm
  group_id = var.group_id
  members  = var.members
}

resource "keycloak_group_roles" "assistant" {
  realm_id   = var.realm
  group_id   = var.group_id
  role_ids   = var.role_ids
  exhaustive = true
}
