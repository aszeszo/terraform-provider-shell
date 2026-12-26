terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

provider "shell" {}

resource "shell_directory" "app" {
  path = "/tmp/shell-provider-test/symlink-example"
}

resource "shell_file" "release" {
  filename = "${shell_directory.app.path}/release.txt"
  content  = "release payload"
}

resource "shell_symlink" "current" {
  path   = "${shell_directory.app.path}/current"
  target = shell_file.release.filename
}

data "shell_symlink" "current" {
  path = shell_symlink.current.path

  depends_on = [shell_symlink.current]
}

output "current_target" {
  value = data.shell_symlink.current.target
}

output "current_target_exists" {
  value = data.shell_symlink.current.target_exists
}
