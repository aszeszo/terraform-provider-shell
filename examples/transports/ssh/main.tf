terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

variable "ssh_host" {
  description = "SSH host to connect to"
  type        = string
}

variable "ssh_user" {
  description = "SSH user"
  type        = string
  default     = "deploy"
}

variable "ssh_private_key_path" {
  description = "Path to SSH private key"
  type        = string
  default     = "~/.ssh/id_ed25519"
}

provider "shell" {
  transport {
    type = "ssh"
    ssh {
      host        = var.ssh_host
      user        = var.ssh_user
      private_key = file(pathexpand(var.ssh_private_key_path))

      # Verify the server against the local known_hosts file.
      host_key_policy = "strict"

      # shell = "/bin/bash"  # override default shell (/usr/bin/env sh)
    }
  }
}

# Get hostname of remote machine
data "shell_script" "remote_hostname" {
  script = "echo '{\"hostname\":\"'$(hostname)'\",\"kernel\":\"'$(uname -r)'\"}'"
}

output "remote_hostname" {
  value = data.shell_script.remote_hostname.output["hostname"]
}

output "remote_kernel" {
  value = data.shell_script.remote_hostname.output["kernel"]
}

# Create a file on the remote host
resource "shell_file" "remote_config" {
  filename = "/tmp/terraform-test-config.yaml"
  content  = "managed_by: terraform\n"
}

# Read a file from the remote host
data "shell_file" "etc_hostname" {
  filename = "/etc/hostname"
}

output "etc_hostname_content" {
  value = data.shell_file.etc_hostname.content
}
