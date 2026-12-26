terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

# Use a dedicated, already-running container or pass a container resource ID.
variable "container" {
  type = string
}

provider "shell" {
  transport {
    type = "docker"
    docker {
      container = var.container
      # To select a replica, replace container above with both lines below.
      # label     = { app = "example" }
      # selection = "first"

      # Set host explicitly for a custom daemon or set DOCKER_HOST.
    }
  }
}

resource "shell_file" "config" {
  filename = "/tmp/example-app.conf"
  content  = "port=8080\n"
}

data "shell_file" "hostname" {
  filename = "/etc/hostname"
}

output "hostname" {
  value = trimspace(data.shell_file.hostname.content)
}
