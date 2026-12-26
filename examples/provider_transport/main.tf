terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

# Example: provider-level transport configuration
# All resources/data sources will use this transport by default.
# Individual resources can override via their own transport block.

provider "shell" {
  environment = {
    LOG_LEVEL = "info"
  }

  transport {
    type = "local"
    local {
      shell = "/usr/bin/env sh" # override default shell (/usr/bin/env sh)
      args  = ["-s"]
    }
  }
}

# Uses provider-level transport
data "shell_script" "whoami" {
  script = "echo '{\"user\":\"'$(whoami)'\"}'"
}

# Override transport at resource level
resource "shell_script" "custom_transport" {
  commands {
    create = "echo '{\"transport\":\"custom\"}'"
    delete = "echo '{}'"
  }

  transport {
    type = "local"
    local {
      shell = "/bin/sh"
      args  = ["-s"]
    }
  }
}

output "current_user" {
  value = data.shell_script.whoami.output["user"]
}
