variable "token" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "shell_sensitive_file" "example" {
  filename           = "./private/token"
  content_wo         = var.token
  content_wo_version = 1
}
