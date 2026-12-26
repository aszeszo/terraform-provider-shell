terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

variable "token" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "shell_sensitive_file" "token" {
  filename           = "./private/token"
  content_wo         = var.token
  content_wo_version = 1
}
