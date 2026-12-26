terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

provider "shell" {}

variable "secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "shell_script" "privileged_script" {
  commands {
    create = <<-SH
      set -e
      test "$(id -u)" = 0
      echo '{"created":"true"}'
    SH

    delete = <<-SH
      echo '{}'
    SH
  }

  privilege_escalation {
    sudo = true
  }
}

resource "shell_directory" "privileged_dir" {
  path                 = "/var/lib/terraform-shell-example"
  directory_permission = "0755"
  owner                = "root"
  group                = "root"
  force_destroy        = false

  privilege_escalation {
    sudo = true
  }
}

resource "shell_file" "privileged_file" {
  filename        = "${shell_directory.privileged_dir.path}/config.txt"
  content         = "managed by terraform-provider-shell"
  file_permission = "0644"
  owner           = "root"
  group           = "root"

  privilege_escalation {
    sudo = true
  }
}

resource "shell_sensitive_file" "privileged_secret" {
  filename           = "${shell_directory.privileged_dir.path}/secret.txt"
  content_wo         = var.secret
  content_wo_version = 1
  file_permission    = "0600"
  owner              = "root"
  group              = "root"

  privilege_escalation {
    sudo = true
  }
}

resource "shell_symlink" "privileged_link" {
  path   = "${shell_directory.privileged_dir.path}/current-secret"
  target = shell_sensitive_file.privileged_secret.filename
  owner  = "root"
  group  = "root"

  privilege_escalation {
    sudo = true
  }
}
