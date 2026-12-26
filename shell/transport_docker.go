// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
)

// DockerTransport executes scripts inside Docker containers.
type DockerTransport struct {
	cfg       *DockerTransportConfig
	client    client.APIClient
	container string
	shared    bool
}

func dockerClient(cfg *DockerTransportConfig) (*client.Client, error) {
	host := cmp.Or(cfg.Host, os.Getenv("DOCKER_HOST"))
	if host == "" && os.Getenv("DOCKER_CONTEXT") != "" && os.Getenv("DOCKER_CONTEXT") != "default" {
		return nil, fmt.Errorf("specify docker.host for a non-default Docker context")
	}
	opts := []client.Opt{client.WithUserAgent("terraform-provider-shell"), client.WithAPIVersionFromEnv()}
	if host != "" {
		expanded, err := expandHome(host)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(expanded, "/") || strings.HasPrefix(expanded, ".") {
			abs, err := filepath.Abs(expanded)
			if err != nil {
				return nil, err
			}
			expanded = "unix://" + abs
		}
		if !strings.HasPrefix(expanded, "unix://") && !strings.HasPrefix(expanded, "tcp://") && !strings.HasPrefix(expanded, "npipe://") {
			return nil, fmt.Errorf("use a Docker socket path, unix://, tcp:// or npipe:// host")
		}
		opts = append(opts, client.WithHost(expanded))
	}
	// Honor the Docker environment but never downgrade certificate validation.
	dir := cmp.Or(cfg.CertPath, os.Getenv("DOCKER_CERT_PATH"))
	if cfg.TLSVerify || dir != "" || os.Getenv("DOCKER_TLS_VERIFY") != "" {
		dir, err := expandHome(cmp.Or(dir, "~/.docker"))
		if err != nil {
			return nil, err
		}
		opts = append(opts, client.WithTLSClientConfig(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")))
	}
	return client.New(opts...)
}

func NewDockerTransport(ctx context.Context, cfg *DockerTransportConfig) (*DockerTransport, error) {
	if err := (&TransportConfig{Type: "docker", Docker: cfg}).validate(); err != nil {
		return nil, err
	}
	cli, err := dockerClient(cfg)
	if err != nil {
		return nil, err
	}
	transport, err := dockerTarget(ctx, cli, *cfg, false)
	if err != nil {
		_ = cli.Close()
	}
	return transport, err
}

func dockerTarget(ctx context.Context, cli client.APIClient, cfg DockerTransportConfig, shared bool) (*DockerTransport, error) {
	cfg.Shell = cmp.Or(cfg.Shell, "/usr/bin/env sh")
	id, err := resolveContainer(ctx, cli, &cfg)
	if err != nil {
		return nil, err
	}
	return &DockerTransport{client: cli, cfg: &cfg, container: id, shared: shared}, nil
}

func resolveContainer(ctx context.Context, cli client.APIClient, cfg *DockerTransportConfig) (string, error) {
	if cfg.Container != "" {
		inspected, err := cli.ContainerInspect(ctx, cfg.Container, client.ContainerInspectOptions{})
		if err != nil {
			return "", fmt.Errorf("cannot inspect Docker container: %w", err)
		}
		if inspected.Container.ID == "" || inspected.Container.State == nil || !inspected.Container.State.Running {
			return "", fmt.Errorf("container is not running")
		}
		return inspected.Container.ID, nil
	}

	filterArgs := client.Filters{}.Add("status", "running")

	if cfg.Image != "" {
		filterArgs = filterArgs.Add("ancestor", cfg.Image)
	}
	for k, v := range cfg.Labels {
		filterArgs = filterArgs.Add("label", fmt.Sprintf("%s=%s", k, v))
	}

	containers, err := cli.ContainerList(ctx, client.ContainerListOptions{Filters: filterArgs})
	if err != nil {
		return "", fmt.Errorf("failed to list containers: %w", err)
	}
	matches := make([]candidate, len(containers.Items))
	for i, item := range containers.Items {
		// Docker returns the primary name first with a leading slash.
		name := item.ID
		if len(item.Names) > 0 {
			name = strings.TrimPrefix(item.Names[0], "/")
		}
		matches[i] = candidate{name: name, id: item.ID}
		if item.Created > 0 {
			matches[i].created = time.Unix(item.Created, 0)
		}
	}
	index, err := chooseTarget(matches, cfg.Selection, "container")
	if err != nil {
		return "", err
	}
	return matches[index].id, nil
}

func (t *DockerTransport) Execute(ctx context.Context, script string) (string, string, int, error) {
	execConfig := client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          append(strings.Fields(t.cfg.Shell), "-s"),
		User:         t.cfg.User,
	}

	execResp, err := t.client.ExecCreate(ctx, t.container, execConfig)
	if err != nil {
		return "", "", -1, fmt.Errorf("failed to create exec: %w", err)
	}

	attachResp, err := t.client.ExecAttach(ctx, execResp.ID, client.ExecAttachOptions{})
	if err != nil {
		return "", "", -1, fmt.Errorf("failed to attach exec: %w", err)
	}
	defer attachResp.Close()
	stop := context.AfterFunc(ctx, func() { _ = attachResp.Conn.Close() })
	defer stop()
	written := make(chan error, 1)

	go func() {
		_, err := io.Copy(attachResp.Conn, strings.NewReader(script))
		if err == nil {
			err = attachResp.CloseWrite()
		}
		if err != nil {
			_ = attachResp.Conn.Close()
		}
		written <- err
	}()

	var stdoutBuf, stderrBuf outputBuffer
	_, err = stdcopy.StdCopy(&stdoutBuf, &stderrBuf, attachResp.Reader)
	if err != nil {
		return "", "", -1, fmt.Errorf("failed to read exec output: %w", err)
	}

	if err := <-written; err != nil {
		return "", "", -1, err
	}
	// Poll until the exec has actually exited; ContainerExecInspect returns
	// ExitCode=-1 when the exit code hasn't been recorded yet (race condition).
	var inspectResp client.ExecInspectResult
	for {
		inspectResp, err = t.client.ExecInspect(ctx, execResp.ID, client.ExecInspectOptions{})
		if err != nil {
			return stdoutBuf.String(), stderrBuf.String(), -1, fmt.Errorf("failed to inspect exec: %w", err)
		}
		if !inspectResp.Running && inspectResp.ExitCode >= 0 {
			break
		}
		select {
		case <-ctx.Done():
			return stdoutBuf.String(), stderrBuf.String(), -1, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}

	if stdoutBuf.overflow || stderrBuf.overflow {
		return "", "", -1, fmt.Errorf("output too large")
	}
	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()
	exitCode := inspectResp.ExitCode

	if exitCode != 0 {
		return stdout, stderr, exitCode, fmt.Errorf("script exited with code %d", exitCode)
	}

	return stdout, stderr, 0, nil
}

func (t *DockerTransport) Close() error {
	if t.client != nil && !t.shared {
		return t.client.Close()
	}
	return nil
}

func (t *DockerTransport) Kind() string { return "docker" }

func (t *DockerTransport) Identity() string { return t.client.DaemonHost() + "\x00" + t.container }
