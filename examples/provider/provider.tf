terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

provider "shell" {
  timeout = "2m"
}

resource "shell_file" "message" {
  filename = "./message.txt"
  content  = "Hello from shell!\n"
}
