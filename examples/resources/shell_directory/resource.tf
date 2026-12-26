resource "shell_directory" "example" {
  path                 = "./app"
  directory_permission = "0750"
}
