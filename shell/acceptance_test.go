// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell_test

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestAccShellScriptResource_basic(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "test.txt")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_script" "test" {
  commands {
    create = "echo '{\"path\":\"%s\"}' && touch '%s'"
    delete = "rm -f '%s' && echo '{}'"
  }
}
`, testFile, testFile, testFile),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("shell_script.test", "id"),
					resource.TestCheckResourceAttr("shell_script.test", "output.path", testFile),
				),
			},
		},
	})
}

func TestAccShellScriptResource_withReadAndUpdate(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "test.txt")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_script" "test" {
  commands {
    create = "echo 'hello' > '%s' && echo '{\"content\":\"hello\"}'"
    read   = <<-BASH
      if [ -f '%s' ]; then
        CONTENT=$(cat '%s')
        echo "{\"content\":\"$CONTENT\"}"
      fi
    BASH
    update = "echo 'world' > '%s' && echo '{\"content\":\"world\"}'"
    delete = "rm -f '%s' && echo '{}'"
  }
}
`, testFile, testFile, testFile, testFile, testFile),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("shell_script.test", "output.content", "hello"),
				),
			},
		},
	})
}

func TestAccShellScriptResource_scriptVariables(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "vartest.txt")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_script" "test" {
  commands {
    create = <<-BASH
      echo "$SHELL_VAR_content" > "$SHELL_VAR_path"
      echo "{\"path\":\"$SHELL_VAR_path\"}"
    BASH
    delete = "rm -f \"$SHELL_VAR_path\" && echo '{}'"
  }

  script_variables = {
    path    = "%s"
    content = "hello from vars"
  }
}
`, testFile),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("shell_script.test", "output.path", testFile),
				),
			},
		},
	})
}

func TestAccShellScriptDataSource_basic(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: `
data "shell_script" "test" {
  script = "echo '{\"hostname\":\"'$(hostname)'\"}'"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("data.shell_script.test", "output.hostname"),
				),
			},
		},
	})
}

func TestAccShellFileResource_content(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "testfile.txt")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_file" "test" {
  filename = "%s"
  content  = "hello world"
}
`, testFile),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("shell_file.test", "id"),
					resource.TestCheckResourceAttrSet("shell_file.test", "content_sha256"),
					resource.TestCheckResourceAttrSet("shell_file.test", "content_md5"),
				),
			},
			{
				ResourceName:            "shell_file.test",
				ImportState:             true,
				ImportStateId:           testFile,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"content", "content_md5", "directory_permission"},
			},
		},
		CheckDestroy: func(s *terraform.State) error {
			if _, err := os.Stat(testFile); !os.IsNotExist(err) {
				return fmt.Errorf("file %s still exists", testFile)
			}
			return nil
		},
	})
}

func TestAccShellFileResource_ownershipNumericAndNamed(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "owned.txt")

	uid := fmt.Sprint(os.Getuid())
	gid := fmt.Sprint(os.Getgid())
	usr, err := user.Current()
	if err != nil {
		t.Fatalf("looking up current user: %v", err)
	}
	grp, err := user.LookupGroupId(gid)
	if err != nil {
		t.Skipf("looking up group %s: %v", gid, err)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				// Numeric uid/gid must survive the post-apply refresh without drift.
				Config: fmt.Sprintf(`
resource "shell_file" "test" {
  filename = "%s"
  content  = "owned"
  owner    = "%s"
  group    = "%s"
}
`, testFile, uid, gid),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("shell_file.test", "owner", uid),
					resource.TestCheckResourceAttr("shell_file.test", "group", gid),
				),
			},
			{
				// Switching to the equivalent names must also refresh cleanly.
				Config: fmt.Sprintf(`
resource "shell_file" "test" {
  filename = "%s"
  content  = "owned"
  owner    = "%s"
  group    = "%s"
}
`, testFile, usr.Username, grp.Name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("shell_file.test", "owner", usr.Username),
					resource.TestCheckResourceAttr("shell_file.test", "group", grp.Name),
				),
			},
		},
	})
}

func TestAccShellFileDataSource_basic(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "readfile.txt")
	if err := os.WriteFile(testFile, []byte("test content"), 0644); err != nil {
		t.Fatal(err)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "shell_file" "test" {
  filename = "%s"
}
`, testFile),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.shell_file.test", "exists", "true"),
					resource.TestCheckResourceAttr("data.shell_file.test", "content", "test content"),
					resource.TestCheckResourceAttrSet("data.shell_file.test", "content_base64"),
					resource.TestCheckResourceAttrSet("data.shell_file.test", "content_sha256"),
				),
			},
		},
	})
}

func TestAccShellFileDataSource_missingFile(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: `
data "shell_file" "test" {
  filename = "/nonexistent/path/file.txt"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.shell_file.test", "exists", "false"),
				),
			},
		},
	})
}

func TestAccShellDirectoryResource_basic(t *testing.T) {
	tmpDir := t.TempDir()
	testDir := filepath.Join(tmpDir, "testdir")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_directory" "test" {
  path = "%s"
}
`, testDir),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("shell_directory.test", "id"),
				),
			},
			{
				ResourceName:            "shell_directory.test",
				ImportState:             true,
				ImportStateId:           testDir,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"force_destroy"},
			},
		},
	})
}

func TestAccShellDirectoryResource_forceDestroy(t *testing.T) {
	tmpDir := t.TempDir()
	testDir := filepath.Join(tmpDir, "forcedir")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_directory" "test" {
  path          = "%s"
  force_destroy = true
}
`, testDir),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("shell_directory.test", "id"),
				),
			},
		},
	})
}

func TestAccShellDirectoryDataSource_basic(t *testing.T) {
	tmpDir := t.TempDir()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "shell_directory" "test" {
  path         = "%s"
  list_entries = true
}
`, tmpDir),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.shell_directory.test", "exists", "true"),
					resource.TestCheckResourceAttrSet("data.shell_directory.test", "directory_permission"),
				),
			},
		},
	})
}

func TestAccShellDirectoryDataSource_missingDir(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: `
data "shell_directory" "test" {
  path = "/nonexistent/path/dir"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.shell_directory.test", "exists", "false"),
				),
			},
		},
	})
}

func TestAccShellSymlinkResource_basic(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "target.txt")
	link := filepath.Join(tmpDir, "link.txt")
	if err := os.WriteFile(target, []byte("target content"), 0644); err != nil {
		t.Fatal(err)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_symlink" "test" {
  path   = "%s"
  target = "%s"
}
`, link, target),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("shell_symlink.test", "id"),
					resource.TestCheckResourceAttr("shell_symlink.test", "target", target),
					func(_ *terraform.State) error {
						actual, err := os.Readlink(link)
						if err != nil {
							return err
						}
						if actual != target {
							return fmt.Errorf("expected symlink target %q, got %q", target, actual)
						}
						return nil
					},
				),
			},
			{
				ResourceName:            "shell_symlink.test",
				ImportState:             true,
				ImportStateId:           link,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"replace_existing", "directory_permission"},
			},
		},
		CheckDestroy: func(s *terraform.State) error {
			if _, err := os.Lstat(link); !os.IsNotExist(err) {
				return fmt.Errorf("symlink %s still exists", link)
			}
			if _, err := os.Stat(target); err != nil {
				return fmt.Errorf("target %s should not be removed: %w", target, err)
			}
			return nil
		},
	})
}

func TestAccShellSymlinkResource_updateTarget(t *testing.T) {
	tmpDir := t.TempDir()
	targetA := filepath.Join(tmpDir, "a.txt")
	targetB := filepath.Join(tmpDir, "b.txt")
	link := filepath.Join(tmpDir, "link.txt")
	if err := os.WriteFile(targetA, []byte("a"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetB, []byte("b"), 0644); err != nil {
		t.Fatal(err)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_symlink" "test" {
  path   = "%s"
  target = "%s"
}
`, link, targetA),
				Check: resource.TestCheckResourceAttr("shell_symlink.test", "target", targetA),
			},
			{
				Config: fmt.Sprintf(`
resource "shell_symlink" "test" {
  path   = "%s"
  target = "%s"
}
`, link, targetB),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("shell_symlink.test", "target", targetB),
					func(_ *terraform.State) error {
						actual, err := os.Readlink(link)
						if err != nil {
							return err
						}
						if actual != targetB {
							return fmt.Errorf("expected symlink target %q, got %q", targetB, actual)
						}
						return nil
					},
				),
			},
		},
	})
}

func TestAccShellSymlinkDataSource_basic(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "target.txt")
	link := filepath.Join(tmpDir, "link.txt")
	if err := os.WriteFile(target, []byte("target content"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "shell_symlink" "test" {
  path = "%s"
}
`, link),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.shell_symlink.test", "exists", "true"),
					resource.TestCheckResourceAttr("data.shell_symlink.test", "target", target),
					resource.TestCheckResourceAttr("data.shell_symlink.test", "target_exists", "true"),
				),
			},
		},
	})
}

func TestAccShellSymlinkDataSource_missingSymlink(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: `
data "shell_symlink" "test" {
  path = "/nonexistent/path/link"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.shell_symlink.test", "exists", "false"),
					resource.TestCheckResourceAttr("data.shell_symlink.test", "target_exists", "false"),
				),
			},
		},
	})
}

// Exercise drift with unchanged configuration and verify clean post-apply plans.
func TestAccShellScriptResource_driftRepair(t *testing.T) {
	testFile := filepath.Join(t.TempDir(), "drift.txt")
	config := fmt.Sprintf(`
resource "shell_script" "test" {
  commands {
    create = "printf desired > '%[1]s'; echo '{\"update_required\":false}'"
    read = "if test -f '%[1]s' && test \"$(cat '%[1]s')\" = desired; then echo '{\"update_required\":false}'; else echo '{\"update_required\":true}'; fi"
    update = "printf desired > '%[1]s'; echo '{\"update_required\":false}'"
    delete = "rm -f '%[1]s'"
  }
}
`, testFile)
	check := resource.ComposeTestCheckFunc(
		resource.TestCheckResourceAttr("shell_script.test", "update_required", "false"),
		func(_ *terraform.State) error {
			content, err := os.ReadFile(testFile)
			if err != nil {
				return err
			}
			if string(content) != "desired" {
				return fmt.Errorf("repair failed: %q", content)
			}
			return nil
		})
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: config, Check: check},
			{PreConfig: func() {
				if err := os.WriteFile(testFile, []byte("drift"), 0600); err != nil {
					t.Fatal(err)
				}
			}, Config: config, Check: check},
			{PreConfig: func() {
				if err := os.Remove(testFile); err != nil {
					t.Fatal(err)
				}
			}, Config: config, Check: check},
		},
	})
}

func TestAccShellScriptResource_driftRepairFailure(t *testing.T) {
	testFile := filepath.Join(t.TempDir(), "drift.txt")
	config := fmt.Sprintf(`
resource "shell_script" "test" {
 commands {
  create = "touch '%[1]s'; echo '{\"update_required\":false}'"
  read = "if test -f '%[1]s'; then echo '{\"update_required\":false}'; else echo '{\"update_required\":true}'; fi"
  update = "echo '{\"update_required\":false}'"
  delete = "rm -f '%[1]s'"
 }
}
`, testFile)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: config},
			{PreConfig: func() {
				if err := os.Remove(testFile); err != nil {
					t.Fatal(err)
				}
			}, Config: config, ExpectError: regexp.MustCompile("Script repair incomplete")},
		},
	})
}

func TestAccShellScriptResource_directoryDriftRepair(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed")
	config := fmt.Sprintf(`
resource "shell_script" "test" {
 commands {
  create = "mkdir -p '%[1]s'; chmod 700 '%[1]s'; echo '{\"update_required\":false}'"
  read = "if test -d '%[1]s' && test \"$(ls -ld '%[1]s' | cut -c1-10)\" = drwx------; then echo '{\"update_required\":false}'; else echo '{\"update_required\":true}'; fi"
  delete = "rmdir '%[1]s'"
 }
}
`, dir)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: config},
			{PreConfig: func() {
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}, Config: config, Check: resource.TestCheckResourceAttr("shell_script.test", "update_required", "false")},
			{PreConfig: func() {
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
			}, Config: config},
		},
	})
}

func TestAccSensitiveFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "private")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "shell_sensitive_file" "test" {
  filename = %q
  content = "sample"
}
data "shell_sensitive_file" "test" {
  filename = shell_sensitive_file.test.filename
}
`, file),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.shell_sensitive_file.test", "content", "sample"),
					resource.TestCheckResourceAttr("data.shell_sensitive_file.test", "file_permission", "0600"),
				),
			},
			{
				ResourceName:            "shell_sensitive_file.test",
				ImportState:             true,
				ImportStateId:           file,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"content", "content_md5", "directory_permission"},
			},
		},
	})
}

func TestAccConflictingContent(t *testing.T) {
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{{
			Config: `
resource "shell_sensitive_file" "test" {
  filename = "./unused"
  content = "one"
  content_wo = "two"
  content_wo_version = 1
}
`,
			ExpectError: regexp.MustCompile("Invalid file content"),
		}},
	})
}
