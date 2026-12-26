// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// Transport executes a shell script on some target by piping the script to the
// target's shell via stdin.
type Transport interface {
	Execute(ctx context.Context, script string) (stdout, stderr string, exitCode int, err error)
	Close() error
	Kind() string
	Identity() string
}

// TransportConfig holds resolved configuration for constructing a transport.
type TransportConfig struct {
	Type       string                     `tfsdk:"type"`
	Local      *LocalTransportConfig      `tfsdk:"local"`
	SSH        *SSHTransportConfig        `tfsdk:"ssh"`
	Docker     *DockerTransportConfig     `tfsdk:"docker"`
	Kubernetes *KubernetesTransportConfig `tfsdk:"kubernetes"`
}

type LocalTransportConfig struct {
	Shell                string            `tfsdk:"shell"`
	Args                 []string          `tfsdk:"args"`
	Command              []string          `tfsdk:"command"`
	Environment          map[string]string `tfsdk:"environment"`
	SensitiveEnvironment map[string]string `tfsdk:"sensitive_environment"`
}

type SSHTransportConfig struct {
	Host           string   `tfsdk:"host"`
	Port           int64    `tfsdk:"port"`
	User           string   `tfsdk:"user"`
	PrivateKey     string   `tfsdk:"private_key"`
	Certificate    string   `tfsdk:"certificate"`
	Password       string   `tfsdk:"password"`
	AuthMethods    []string `tfsdk:"auth_methods"`
	KnownHosts     string   `tfsdk:"known_hosts"`
	HostKeyPolicy  string   `tfsdk:"host_key_policy"`
	Shell          string   `tfsdk:"shell"`
	ConnectTimeout string   `tfsdk:"connect_timeout"`
}

type DockerTransportConfig struct {
	Selection string            `tfsdk:"selection"`
	Host      string            `tfsdk:"host"`
	TLSVerify bool              `tfsdk:"tls_verify"`
	CertPath  string            `tfsdk:"cert_path"`
	Container string            `tfsdk:"container"`
	Image     string            `tfsdk:"image"`
	Labels    map[string]string `tfsdk:"label"`
	Shell     string            `tfsdk:"shell"`
	User      string            `tfsdk:"user"`
}

type KubernetesTransportConfig struct {
	Selection             string   `tfsdk:"selection"`
	ConfigPaths           []string `tfsdk:"config_paths"`
	ConfigContextCluster  string   `tfsdk:"config_context_cluster"`
	ConfigContextAuthInfo string   `tfsdk:"config_context_auth_info"`
	ConfigPath            string   `tfsdk:"config_path"`
	ConfigContext         string   `tfsdk:"config_context"`
	Namespace             string   `tfsdk:"namespace"`
	Pod                   string   `tfsdk:"pod"`
	PodLabel              string   `tfsdk:"pod_label"`
	Container             string   `tfsdk:"container"`
	Shell                 string   `tfsdk:"shell"`
}

func NewTransport(ctx context.Context, cfg *TransportConfig) (Transport, error) {
	if cfg == nil {
		return NewLocalTransport(&LocalTransportConfig{}), nil
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	switch cfg.Type {
	case "local":
		if cfg.Local == nil {
			return NewLocalTransport(&LocalTransportConfig{}), nil
		}
		return NewLocalTransport(cfg.Local), nil
	case "ssh":
		return NewSSHTransport(ctx, cfg.SSH)
	case "docker":
		c := *cfg.Docker
		return NewDockerTransport(ctx, &c)
	case "kubernetes":
		c := *cfg.Kubernetes
		return NewKubernetesTransport(ctx, &c)
	}
	return nil, fmt.Errorf("unknown transport")
}

func (cfg *TransportConfig) validate() error {
	if cfg.Type == "" || (cfg.Local != nil && cfg.Type != "local") || (cfg.SSH != nil && cfg.Type != "ssh") || (cfg.Docker != nil && cfg.Type != "docker") || (cfg.Kubernetes != nil && cfg.Type != "kubernetes") {
		return fmt.Errorf("set type and only the corresponding transport block")
	}
	switch cfg.Type {
	case "local":
		if c := cfg.Local; c != nil {
			if err := validateNames(c.Environment, c.SensitiveEnvironment, nil, nil); err != nil {
				return err
			}
			shell := c.Shell
			if shell == "" {
				shell = "sh"
			}
			return validateInterpreter(append([]string{shell}, c.Args...))
		}
	case "ssh":
		c := cfg.SSH
		if c == nil || strings.TrimSpace(c.Host) == "" || strings.TrimSpace(c.User) == "" || c.Port < 0 || c.Port > 65535 {
			return fmt.Errorf("supply SSH host, user and a valid port")
		}
		if c.Shell != "" && strings.TrimSpace(c.Shell) == "" {
			return fmt.Errorf("shell cannot be blank")
		}
		for _, method := range c.AuthMethods {
			if method != "agent" && method != "publickey" && method != "password" {
				return fmt.Errorf("invalid SSH authentication method")
			}
		}
		if c.ConnectTimeout != "" {
			if t, err := time.ParseDuration(c.ConnectTimeout); err != nil || t <= 0 {
				return fmt.Errorf("invalid SSH timeout")
			}
		}
		if c.KnownHosts != "" && c.HostKeyPolicy == "tofu" {
			return fmt.Errorf("trust-on-first-use requires a persistent known_hosts file. Omit inline known_hosts or use strict checking")
		}
	case "docker":
		c := cfg.Docker
		if c != nil && c.Shell != "" && strings.TrimSpace(c.Shell) == "" {
			return fmt.Errorf("shell cannot be blank")
		}
		if c == nil || (strings.TrimSpace(c.Container) != "") == (strings.TrimSpace(c.Image) != "" || len(c.Labels) > 0) {
			return fmt.Errorf("specify either a Docker container or an image/label selector")
		}
		return validateSelection(c.Selection, c.Container != "")
	case "kubernetes":
		c := cfg.Kubernetes
		if c != nil && c.Shell != "" && strings.TrimSpace(c.Shell) == "" {
			return fmt.Errorf("shell cannot be blank")
		}
		if c != nil && c.ConfigPath != "" && len(c.ConfigPaths) > 0 {
			return fmt.Errorf("config_path and config_paths are mutually exclusive")
		}
		if c == nil || (strings.TrimSpace(c.Pod) != "") == (strings.TrimSpace(c.PodLabel) != "") {
			return fmt.Errorf("specify exactly one of pod and pod_label")
		}
		return validateSelection(c.Selection, c.Pod != "")
	default:
		return fmt.Errorf("unknown transport type")
	}
	return nil
}

func validateInterpreter(argv []string) error {
	if len(argv) > 0 && strings.TrimSpace(argv[0]) == "" {
		return fmt.Errorf("interpreter cannot be blank")
	}
	for _, arg := range argv {
		if arg == "-c" {
			return fmt.Errorf("use a shell that reads stdin, for example /bin/bash with -s")
		}
	}
	return nil
}

func transportConfigFromObject(ctx context.Context, obj types.Object) (*TransportConfig, diag.Diagnostics) {
	var diags diag.Diagnostics
	if obj.IsNull() {
		return nil, nil
	}
	if obj.IsUnknown() {
		diags.AddError("Unknown transport", "Resolve the execution target before running commands.")
		return nil, diags
	}
	var cfg TransportConfig
	diags.Append(obj.As(ctx, &cfg, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
	if diags.HasError() {
		return nil, diags
	}
	if err := cfg.validate(); err != nil {
		diags.AddError("Invalid transport", err.Error())
	}
	return &cfg, diags
}

const maxOutput = 16 << 20

// Keep draining the stream on overflow to avoid a pipe deadlock.
type outputBuffer struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *outputBuffer) Write(p []byte) (int, error) {
	if b.overflow || len(p) > maxOutput-b.buf.Len() {
		b.overflow = true
		return len(p), nil
	}
	return b.buf.Write(p)
}
func (b *outputBuffer) String() string { return b.buf.String() }
