terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

resource "shell_script" "local_example" {
  interpreter       = ["/bin/sh", "-s"]
  working_directory = path.module

  commands {
    create = <<-SH
      set -e
      printf desired > example-marker
      echo '{"update_required":false}'
    SH
    read   = <<-SH
      set -e
      if [ -f example-marker ]; then
        value=$(cat example-marker)
        if [ "$value" = desired ]; then
          echo '{"update_required":false}'
        else
          echo '{"update_required":true}'
        fi
      fi
    SH
    delete = "rm -f example-marker"
  }
}
