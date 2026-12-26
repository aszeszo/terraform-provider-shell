// SPDX-License-Identifier: MPL-2.0
package shell

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

const probeScript = "echo '{\"ok\":true}'\n"

func checkExec(t *testing.T, cfg *TransportConfig) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	tr, err := NewTransport(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	out, stderr, code, err := tr.Execute(ctx, probeScript)
	if err != nil || code != 0 || strings.TrimSpace(out) != `{"ok":true}` || stderr != "" {
		t.Fatalf("exec failed with status %d: %v", code, err)
	}
}

func TestDockerAPI(t *testing.T) {
	for _, key := range []string{"DOCKER_HOST", "DOCKER_API_VERSION", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_CONTEXT"} {
		t.Setenv(key, "")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/_ping":
			w.Header().Set("API-Version", "1.52")
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			if !strings.Contains(r.URL.Query().Get("filters"), "app=demo") {
				t.Error("missing Docker label filter")
			}
			fmt.Fprint(w, `[{"Id":"other","Names":["/beta"],"Created":2},{"Id":"resolved","Names":["/alpha"],"Created":1}]`)
		case strings.HasSuffix(r.URL.Path, "/containers/demo/json"):
			fmt.Fprint(w, `{"Id":"resolved","State":{"Running":true}}`)
		case strings.HasSuffix(r.URL.Path, "/containers/resolved/exec"):
			var body struct {
				AttachStdin, AttachStderr, AttachStdout, Tty bool
				Cmd                                          []string
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.AttachStdin || !body.AttachStderr || !body.AttachStdout || body.Tty || strings.Join(body.Cmd, " ") != "/usr/bin/env sh -s" {
				t.Error("wrong exec parameters", err)
			}
			fmt.Fprint(w, `{"Id":"execution"}`)
		case strings.HasSuffix(r.URL.Path, "/exec/execution/start"):
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Error(err)
				return
			}
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"); err != nil {
				t.Error(err)
				return
			}
			b, err := io.ReadAll(rw.Reader)
			if err != nil || string(b) != probeScript {
				t.Error("stdin mismatch", err)
			}
			if _, err := io.WriteString(conn, "\x01\x00\x00\x00\x00\x00\x00\x0b"+`{"ok":true}`); err != nil {
				t.Error(err)
			}
		case strings.HasSuffix(r.URL.Path, "/exec/execution/json"):
			fmt.Fprint(w, `{"Running":false,"ExitCode":0}`)
		default:
			t.Errorf("unexpected Docker request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	host := strings.Replace(server.URL, "http://", "tcp://", 1)
	checkExec(t, &TransportConfig{Type: "docker", Docker: &DockerTransportConfig{Host: host, Container: "demo"}})
	filtered := &DockerTransportConfig{Host: host, Labels: map[string]string{"app": "demo"}}
	if _, err := NewDockerTransport(t.Context(), filtered); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatalf("ambiguous container selection: %v", err)
	}
	filtered.Selection = "oldest"
	checkExec(t, &TransportConfig{Type: "docker", Docker: filtered})
	if c, err := dockerClient(&DockerTransportConfig{Host: host, CertPath: t.TempDir()}); err == nil {
		_ = c.Close()
		t.Fatal("missing TLS credentials accepted")
	}
}

func TestKubernetesAPI(t *testing.T) {
	for _, key := range []string{"KUBE_CTX", "KUBE_CTX_CLUSTER", "KUBE_CTX_AUTH_INFO", "KUBE_CONFIG_PATH", "KUBE_CONFIG_PATHS"} {
		t.Setenv(key, "")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/selected/pods":
			if r.URL.Query().Get("labelSelector") != "app=demo" || r.URL.Query().Get("fieldSelector") != "status.phase=Running" {
				t.Error("missing pod filters")
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"kind":"PodList","apiVersion":"v1","items":[
			{"metadata":{"name":"alpha","uid":"uid-2","creationTimestamp":"2026-01-01T00:00:00Z"},"status":{"phase":"Running"}},
			{"metadata":{"name":"demo","uid":"uid-1","creationTimestamp":"2026-01-02T00:00:00Z"},"spec":{"containers":[{"name":"sidecar"},{"name":"main"}]},"status":{"phase":"Running"}}]}`)
		case "/api/v1/namespaces/selected/pods/demo/exec":
			q := r.URL.Query()
			if q.Get("container") != "main" || q.Get("stdin") != "true" || strings.Join(q["command"], " ") != "/usr/bin/env sh -s" {
				t.Error("wrong exec options", q)
			}
			upgrade := websocket.Upgrader{Subprotocols: []string{"v5.channel.k8s.io"}}
			conn, err := upgrade.Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			var stdin strings.Builder
			for {
				_, b, err := conn.ReadMessage()
				if err != nil || len(b) == 0 {
					t.Error("stdin", err)
					return
				}
				if b[0] == 255 {
					break
				}
				if b[0] == 0 {
					stdin.Write(b[1:])
				}
			}
			if stdin.String() != probeScript {
				t.Error("stdin mismatch")
			}
			for _, msg := range []string{"\x01" + `{"ok":true}`, "\x03" + `{"status":"Success"}`} {
				if err := conn.WriteMessage(websocket.BinaryMessage, []byte(msg)); err != nil {
					t.Error(err)
					return
				}
			}
			if err := conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "")); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected Kubernetes request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "kubeconfig")
	config := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: %s
contexts:
- name: override
  context:
    cluster: test
    namespace: selected
    user: test
users:
- name: test
  user: {}
`, server.URL)
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &KubernetesTransportConfig{ConfigContext: "override", ConfigPaths: []string{path}, PodLabel: "app=demo"}
	if _, err := NewKubernetesTransport(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatalf("ambiguous pod selection: %v", err)
	}
	cfg.Selection = "newest"
	for _, name := range []string{"", "unknown"} {
		cfg.Container = name
		if _, err := NewKubernetesTransport(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "container") {
			t.Fatalf("invalid container %q: %v", name, err)
		}
	}
	cfg.Container = "main"
	checkExec(t, &TransportConfig{Type: "kubernetes", Kubernetes: cfg})
}

func TestLiveTransports(t *testing.T) {
	if value := os.Getenv("SHELL_TEST_LABEL"); value != "" {
		host := os.Getenv("SHELL_TEST_DOCKER_HOST")
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cfg := &DockerTransportConfig{Host: host, Labels: map[string]string{"shell-test": value}}
		if _, err := NewDockerTransport(ctx, cfg); err == nil || !strings.Contains(err.Error(), "multiple") {
			t.Fatalf("expected ambiguity, got %v", err)
		}
		for mode, expected := range map[string]string{
			"first": "a", "last": "z", "oldest": "z", "newest": "a",
		} {
			cfg.Selection = mode
			target, err := NewDockerTransport(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			out, _, code, err := target.Execute(ctx, "hostname\n")
			_ = target.Close()
			if err != nil || code != 0 || strings.TrimSpace(out) != expected {
				t.Fatalf("selection %s: got %q with status %d, %v", mode, out, code, err)
			}
		}
	}
	if id := os.Getenv("SHELL_TEST_CONTAINER"); id != "" {
		checkExec(t, &TransportConfig{Type: "docker", Docker: &DockerTransportConfig{Container: id, Host: os.Getenv("SHELL_TEST_DOCKER_HOST")}})
	} else if pod := os.Getenv("SHELL_TEST_POD"); pod != "" {
		checkExec(t, &TransportConfig{Type: "kubernetes", Kubernetes: &KubernetesTransportConfig{Pod: pod, ConfigPath: os.Getenv("SHELL_TEST_KUBECONFIG")}})
	} else if os.Getenv("SHELL_TEST_LABEL") == "" {
		t.Skip("no disposable integration target configured")
	}
}

func TestSelection(t *testing.T) {
	items := []candidate{
		{"bravo", "3", time.Unix(1, 0)}, {"alpha", "2", time.Unix(2, 0)},
		{"delta", "4", time.Unix(1, 0)}, {"charlie", "1", time.Unix(2, 0)},
	}
	for mode, want := range map[string]string{"first": "alpha", "last": "delta", "oldest": "bravo", "newest": "alpha"} {
		for range len(items) {
			idx, err := chooseTarget(items, mode, "pod")
			if err != nil || items[idx].name != want {
				t.Fatalf("%s: got %v, %v", mode, items[idx], err)
			}
			items = append(items[1:], items[0])
		}
		if validateSelection(mode, true) == nil {
			t.Errorf("accepted %s for named target", mode)
		}
	}
	for _, mode := range []string{"", "unique", "random"} {
		if _, err := chooseTarget(items, mode, "pod"); err == nil {
			t.Errorf("accepted %q for multiple targets", mode)
		}
	}
	if _, err := chooseTarget(nil, "first", "container"); err == nil {
		t.Error("empty filter result accepted")
	}
}
