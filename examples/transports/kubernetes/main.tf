terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

# Use an existing disposable pod with a POSIX shell and a writable /tmp.
variable "pod" {
  type = string
}

variable "container" {
  description = "Container name within the pod. Required if the pod has multiple containers."
  type        = string
  default     = null
}

variable "namespace" {
  type    = string
  default = "default"
}

provider "shell" {
  transport {
    type = "kubernetes"
    kubernetes {
      namespace = var.namespace
      pod       = var.pod
      container = var.container

      # To select a replica, replace pod above with both lines below.
      # pod_label = "app=example"
      # selection = "newest"
      # Use config_path or config_paths to override the default kubeconfig.
    }
  }
}

resource "shell_file" "config" {
  filename = "/tmp/example-app.conf"
  content  = "replicas=3\n"
}

data "shell_script" "pod" {
  script = <<-SH
    set -e
    name=$(hostname)
    printf '{"hostname":"%s"}\n' "$name"
  SH
}

output "hostname" {
  value = data.shell_script.pod.output["hostname"]
}
