terraform {
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.6"
    }
  }
}

provider "docker" {}

resource "docker_network" "lab" {
  for_each = toset(["db", "auth", "policy"])
  name     = "agentproof-${each.key}"
}

resource "docker_volume" "storage" {
  for_each = toset(["postgres", "keycloak"])
  name     = "agentproof-${each.key}"
}
