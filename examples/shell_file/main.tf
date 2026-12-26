terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

provider "shell" {}

# Create a file with content
resource "shell_file" "config" {
  filename = "/tmp/shell-provider-test/config.yaml"
  content  = <<-YAML
    server:
      port: 8080
      host: 0.0.0.0
    database:
      host: localhost
      port: 5432
  YAML

  file_permission      = "0644"
  directory_permission = "0755"

  # To override the default shell, add a transport block:
  # transport {
  #   type = "local"
  #   local {
  #     shell = "/bin/bash"  # override default shell (/usr/bin/env sh)
  #   }
  # }
}

# Read the file back
data "shell_file" "config" {
  filename = shell_file.config.filename

  depends_on = [shell_file.config]
}

output "config_content" {
  value = data.shell_file.config.content
}

output "config_sha256" {
  value = data.shell_file.config.content_sha256
}
