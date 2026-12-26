// SPDX-License-Identifier: MPL-2.0
package shell

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestStrictOutput(t *testing.T) {
	out, private, err := parseOutput("debug\n{\n\"zero\":0,\"n\":100,\"big\":9007199254740993,\"_sensitive\":{\"value\":\"x\"}\n}\n")
	if err != nil || out["zero"] != "0" || out["n"] != "100" || out["big"] != "9007199254740993" || private["value"] != "x" {
		t.Fatal(err, out)
	}
	for _, value := range []string{"not json", "null", "[]", "{}\n{broken", `{"_sensitive":"bad"}`, `{"_sensitive":{}}`} {
		if _, _, err := parseOutput(value); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
}

func TestRunnerWithholdsOutput(t *testing.T) {
	for _, script := range []string{"echo generated-secret; echo error-secret >&2; exit 17", "echo generated-secret"} {
		_, err := NewCommandRunner(nil).Run(t.Context(), RunParams{Stage: "read", Script: script})
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("expected a safe error, got %v", err)
		}
	}
}

func TestRunnerInterpreterDirectoryAndTimeout(t *testing.T) {
	dir := t.TempDir()
	runner := NewCommandRunner(&ProviderData{Interpreter: []string{"/bin/bash", "-s"}})
	_, err := runner.Run(t.Context(), RunParams{Stage: "read", WorkingDirectory: dir, Interpreter: []string{}, Script: `test -n "$BASH_VERSION" && touch here && echo '{}'`})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "here")); err != nil {
		t.Fatal(err)
	}
	_, err = NewCommandRunner(&ProviderData{Timeout: 50 * time.Millisecond}).Run(t.Context(), RunParams{Stage: "read", Script: "exec sleep 10"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
}

func TestUnsafeInputs(t *testing.T) {
	for _, name := range []string{"", "a=b", "a b", "SHELL_ACTION", "PREVIOUS_OUTPUT_JSON", "SHELL_VAR_path", "foo;bar"} {
		if err := validateNames(map[string]string{name: "x"}, nil, nil, nil); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	for _, p := range []string{"/", "//", ".", "..", "/a/..", "dir/.", "-file", "../unsafe", ""} {
		if safePath(p) {
			t.Errorf("accepted %q", p)
		}
	}
	for _, cfg := range []TransportConfig{
		{Type: "docker", Docker: &DockerTransportConfig{}},
		{Type: "ssh", SSH: &SSHTransportConfig{User: "me"}},
		{Type: "local", Docker: &DockerTransportConfig{Container: "a"}},
		{Type: "kubernetes", Kubernetes: &KubernetesTransportConfig{Pod: "a", PodLabel: "b"}},
	} {
		if cfg.validate() == nil {
			t.Error("accepted invalid transport")
		}
	}
}

func TestFileInputsAndModes(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, m := range []shellFileModel{
		{Content: types.StringValue("hello")}, {ContentBase64: types.StringValue("aGVsbG8=")}, {Source: types.StringValue(source)}, {ContentWO: types.StringValue("hello")},
	} {
		b, err := m.resolveContent()
		if err != nil || string(b) != "hello" {
			t.Fatal(err)
		}
	}
	if _, err := (shellFileModel{ContentBase64: types.StringValue("bad")}).resolveContent(); err == nil {
		t.Fatal("invalid base64")
	}
	if refreshedMode(types.StringValue("600"), "0600").ValueString() != "600" {
		t.Error("spurious mode change")
	}
}

func TestBuiltinFileSafety(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "space \" backslash\\ newline\n")
	content := strings.Repeat("x", 256<<10)
	run := func(dest string) error {
		_, err := NewCommandRunner(nil).Run(t.Context(), RunParams{Stage: "create", Script: DefaultFileScript, FilePayload: true, ScriptVariables: map[string]string{
			"filename": dest, "content_base64": base64.StdEncoding.EncodeToString([]byte(content)), "expected_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(content))), "file_permission": "0600", "directory_permission": "0700", "owner": "", "group": fmt.Sprint(os.Getgid()),
		}})
		return err
	}
	if err := run(name); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(name); err != nil || string(b) != content {
		t.Fatal("file mismatch", err)
	}
	if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("incorrect file mode", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(name, link); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{link, dir} {
		if run(dest) == nil {
			t.Error("accepted unsafe destination")
		}
	}
	_, err := NewCommandRunner(nil).Run(t.Context(), RunParams{Stage: "create", Script: DefaultSymlinkScript, ScriptVariables: map[string]string{"path": dir, "target": "anything", "replace_existing": "true", "owner": "", "group": ""}})
	if err == nil {
		t.Fatal("replaced a directory")
	}
	if _, err := os.Stat(name); err != nil {
		t.Fatal(err)
	}
}

func TestHostKeyTrust(t *testing.T) {
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "known_hosts")
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}
	for _, blocked := range []error{&knownhosts.RevokedError{}, &knownhosts.KeyError{Want: []knownhosts.KnownKey{{}}}, errors.New("other error")} {
		cb := tofuCallback(func(string, net.Addr, ssh.PublicKey) error { return blocked }, path)
		if err := cb("host:22", addr, pub); err != blocked {
			t.Error("did not preserve verification error")
		}
	}
	cb := tofuCallback(nil, path)
	for range 2 {
		if err := cb("host:22", addr, pub); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(path); err != nil || strings.Count(string(b), "\n") != 1 {
		t.Fatal("expected one persisted key", err)
	}
}

type dockerList struct {
	client.APIClient
	count int
}

func (d dockerList) ContainerList(context.Context, client.ContainerListOptions) (client.ContainerListResult, error) {
	items := make([]container.Summary, d.count)
	if len(items) > 0 {
		items[0].ID = "only"
	}
	return client.ContainerListResult{Items: items}, nil
}

func TestContainerSelection(t *testing.T) {
	for i := range 3 {
		id, err := resolveContainer(t.Context(), dockerList{count: i}, &DockerTransportConfig{Image: "test"})
		if (i == 1) != (err == nil && id == "only") {
			t.Fatal(i, err)
		}
	}
}
