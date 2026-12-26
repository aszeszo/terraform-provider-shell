// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHTransport executes scripts over SSH.
type SSHTransport struct {
	cfg    *SSHTransportConfig
	client *ssh.Client
}

func NewSSHTransport(ctx context.Context, cfg *SSHTransportConfig) (*SSHTransport, error) {
	local := *cfg
	cfg = &local
	if cfg.Host == "" {
		return nil, fmt.Errorf("ssh host is required")
	}
	if cfg.User == "" {
		return nil, fmt.Errorf("ssh user is required")
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Shell == "" {
		cfg.Shell = "/usr/bin/env sh"
	}
	if cfg.HostKeyPolicy == "" {
		cfg.HostKeyPolicy = "strict"
	}
	if len(cfg.AuthMethods) == 0 {
		cfg.AuthMethods = []string{"agent", "publickey", "password"}
	}
	if cfg.ConnectTimeout == "" {
		cfg.ConnectTimeout = "30s"
	}

	timeout, err := time.ParseDuration(cfg.ConnectTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid connect_timeout: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var dialer net.Dialer
	var authMethods []ssh.AuthMethod
	for _, method := range cfg.AuthMethods {
		switch method {
		case "agent":
			sock := os.Getenv("SSH_AUTH_SOCK")
			if sock == "" {
				continue
			}
			conn, err := dialer.DialContext(ctx, "unix", sock)
			if err != nil {
				continue
			}
			defer conn.Close()
			agentClient := agent.NewClient(conn)
			authMethods = append(authMethods, ssh.PublicKeysCallback(agentClient.Signers))
		case "publickey":
			if cfg.PrivateKey == "" {
				continue
			}
			signer, err := ssh.ParsePrivateKey([]byte(cfg.PrivateKey))
			if err != nil {
				return nil, fmt.Errorf("failed to parse private key: %w", err)
			}
			if cfg.Certificate != "" {
				pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cfg.Certificate))
				if err != nil {
					return nil, fmt.Errorf("failed to parse certificate: %w", err)
				}
				cert, ok := pubKey.(*ssh.Certificate)
				if !ok {
					return nil, fmt.Errorf("certificate is not an SSH certificate")
				}
				certSigner, err := ssh.NewCertSigner(cert, signer)
				if err != nil {
					return nil, fmt.Errorf("failed to create cert signer: %w", err)
				}
				authMethods = append(authMethods, ssh.PublicKeys(certSigner))
			} else {
				authMethods = append(authMethods, ssh.PublicKeys(signer))
			}
		case "password":
			if cfg.Password == "" {
				continue
			}
			authMethods = append(authMethods, ssh.Password(cfg.Password))
		}
	}

	if len(authMethods) == 0 {
		return nil, fmt.Errorf("no valid SSH auth methods available (configured: %v)", cfg.AuthMethods)
	}

	hostKeyCallback, err := resolveHostKeyCallback(cfg)
	if err != nil {
		return nil, err
	}

	sshConfig := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("SSH connection failed: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn, chans, requests, err := ssh.NewClientConn(raw, addr, sshConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to dial SSH %s: %w", addr, err)
	}

	return &SSHTransport{cfg: cfg, client: ssh.NewClient(conn, chans, requests)}, nil
}

func resolveHostKeyCallback(cfg *SSHTransportConfig) (ssh.HostKeyCallback, error) {
	switch cfg.HostKeyPolicy {
	case "insecure":
		return ssh.InsecureIgnoreHostKey(), nil
	case "strict", "tofu":
		var knownHostsPath string
		if cfg.KnownHosts != "" {
			// Write to a temp file for knownhosts.New
			tmpFile, err := os.CreateTemp("", "known_hosts")
			if err != nil {
				return nil, fmt.Errorf("failed to create temp known_hosts: %w", err)
			}
			defer os.Remove(tmpFile.Name())
			if _, err := tmpFile.WriteString(cfg.KnownHosts); err != nil {
				tmpFile.Close()
				return nil, fmt.Errorf("failed to write known_hosts: %w", err)
			}
			tmpFile.Close()
			knownHostsPath = tmpFile.Name()
		} else {
			home, _ := os.UserHomeDir()
			defaultPath := filepath.Join(home, ".ssh", "known_hosts")
			if _, err := os.Stat(defaultPath); err == nil {
				knownHostsPath = defaultPath
			}
		}

		if knownHostsPath == "" && cfg.HostKeyPolicy == "strict" {
			return nil, fmt.Errorf("host_key_policy is \"strict\" but no known_hosts data is available")
		}

		if knownHostsPath != "" {
			callback, err := knownhosts.New(knownHostsPath)
			if err != nil {
				return nil, fmt.Errorf("failed to parse known_hosts: %w", err)
			}
			if cfg.HostKeyPolicy == "tofu" {
				return tofuCallback(callback, knownHostsPath), nil
			}
			return callback, nil
		}

		// tofu with no known_hosts: accept and persist
		home, _ := os.UserHomeDir()
		defaultPath := filepath.Join(home, ".ssh", "known_hosts")
		return tofuCallback(nil, defaultPath), nil

	default:
		return nil, fmt.Errorf("unknown host_key_policy: %s", cfg.HostKeyPolicy)
	}
}

var trustMu sync.Mutex

func tofuCallback(existing ssh.HostKeyCallback, knownHostsPath string) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		trustMu.Lock()
		defer trustMu.Unlock()
		callback := existing
		if _, err := os.Stat(knownHostsPath); err == nil {
			callback, err = knownhosts.New(knownHostsPath)
			if err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if callback != nil {
			err := callback(hostname, remote, key)
			if err == nil {
				return nil
			}
			keyErr, ok := err.(*knownhosts.KeyError)
			if !ok || len(keyErr.Want) > 0 {
				return err
			}
		}
		// Accept and persist
		line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
		dir := filepath.Dir(knownHostsPath)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("failed to create .ssh directory: %w", err)
		}
		f, err := os.OpenFile(knownHostsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("failed to open known_hosts for writing: %w", err)
		}
		defer f.Close()
		if _, err := fmt.Fprintln(f, line); err != nil {
			return fmt.Errorf("failed to write known_hosts entry: %w", err)
		}
		return nil
	}
}

func (t *SSHTransport) Execute(ctx context.Context, script string) (string, string, int, error) {
	stop := context.AfterFunc(ctx, func() { _ = t.client.Close() })
	defer stop()
	session, err := t.client.NewSession()
	if err != nil {
		return "", "", -1, fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer session.Close()

	session.Stdin = strings.NewReader(script)

	var stdoutBuf, stderrBuf outputBuffer
	session.Stdout = &stdoutBuf
	session.Stderr = &stderrBuf

	shellCmd := fmt.Sprintf("%s -s", t.cfg.Shell)
	err = session.Run(shellCmd)

	if stdoutBuf.overflow || stderrBuf.overflow {
		return "", "", -1, fmt.Errorf("output too large")
	}
	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()

	if err != nil {
		if exitErr, ok := err.(*ssh.ExitError); ok {
			return stdout, stderr, exitErr.ExitStatus(), fmt.Errorf("script exited with code %d", exitErr.ExitStatus())
		}
		return stdout, stderr, -1, err
	}

	return stdout, stderr, 0, nil
}

func (t *SSHTransport) Close() error {
	if t.client != nil {
		return t.client.Close()
	}
	return nil
}

func (t *SSHTransport) Kind() string { return "ssh" }

func (t *SSHTransport) Identity() string {
	return fmt.Sprintf("%s@%s:%d", t.cfg.User, t.cfg.Host, t.cfg.Port)
}
