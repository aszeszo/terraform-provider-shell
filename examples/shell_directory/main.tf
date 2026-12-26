terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

provider "shell" {}

# Create a directory
resource "shell_directory" "app" {
  path                 = "/tmp/shell-provider-test/myapp"
  directory_permission = "0755"

  # To override the default shell, add a transport block:
  # transport {
  #   type = "local"
  #   local {
  #     shell = "/bin/bash"  # override default shell (/usr/bin/env sh)
  #   }
  # }
}

# Create a nested directory
resource "shell_directory" "uploads" {
  path          = "/tmp/shell-provider-test/myapp/uploads"
  force_destroy = true

  depends_on = [shell_directory.app]
}

# Read directory metadata
data "shell_directory" "app" {
  path         = shell_directory.app.path
  list_entries = true

  depends_on = [shell_directory.uploads]
}

output "app_exists" {
  value = data.shell_directory.app.exists
}

output "app_entries" {
  value = data.shell_directory.app.entries
}
