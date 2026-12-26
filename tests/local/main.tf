terraform {
  required_version = ">= 1.11"
  required_providers {
    shell = { source = "aszeszo/shell" }
  }
}

variable "secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "revision" {
  type    = number
  default = 1
}

provider "shell" {
  timeout = "30s"
  transport {
    type = "local"
    local {
      shell = "/bin/sh"
    }
  }
}

resource "shell_directory" "dir" {
  path                 = "./managed"
  directory_permission = "700"
}

resource "shell_file" "file" {
  filename        = "${shell_directory.dir.path}/a\"b"
  content         = "hello"
  file_permission = "600"
}

resource "shell_sensitive_file" "secret" {
  filename           = "${shell_directory.dir.path}/secret"
  content_wo         = var.secret
  content_wo_version = var.revision
}

resource "shell_symlink" "link" {
  path       = "${shell_directory.dir.path}/current"
  target     = "a\"b"
  depends_on = [shell_file.file]
}

resource "shell_script" "marker" {
  working_directory = shell_directory.dir.path
  triggers          = { revision = tostring(var.revision) }

  commands {
    create = <<-SH
      printf desired > marker || exit 1
      echo '{"update_required":false}'
    SH
    read   = <<-SH
      if [ -f fail ]; then echo withheld-error >&2; exit 17; fi
      if [ -f malformed ]; then echo malformed; exit 0; fi
      if [ -f marker ]; then
        if [ "$(cat marker)" = desired ]; then
          echo '{"update_required":false}'
        else
          echo '{"update_required":true}'
        fi
      fi
    SH
    delete = "rm -f marker"
  }
}

data "shell_script" "probe" {
  script = "printf '{\"n\":100,\"zero\":0,\"_sensitive\":{\"value\":\"%s%s\"}}' withheld- output"
}

data "shell_directory" "dir" {
  path         = shell_directory.dir.path
  list_entries = true
  depends_on   = [shell_file.file, shell_sensitive_file.secret, shell_symlink.link, shell_script.marker]
}

output "numbers" {
  value = data.shell_script.probe.output
}

output "entries" {
  value = data.shell_directory.dir.entries
}
