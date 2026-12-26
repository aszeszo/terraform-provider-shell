resource "shell_symlink" "example" {
  path   = "./current"
  target = "message.txt"
}
