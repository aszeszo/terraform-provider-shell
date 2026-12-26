// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// LocalTransport executes scripts via os/exec.
type LocalTransport struct {
	Shell                string
	Args                 []string
	Command              []string
	Environment          map[string]string
	SensitiveEnvironment map[string]string
}

func NewLocalTransport(cfg *LocalTransportConfig) *LocalTransport {
	shell := cfg.Shell
	if shell == "" {
		shell = "/usr/bin/env sh"
	}
	args := cfg.Args
	if len(args) == 0 {
		args = []string{"-s"}
	}
	return &LocalTransport{
		Shell:                shell,
		Args:                 args,
		Command:              cfg.Command,
		Environment:          cfg.Environment,
		SensitiveEnvironment: cfg.SensitiveEnvironment,
	}
}

func (t *LocalTransport) Execute(ctx context.Context, script string) (string, string, int, error) {
	var cmdArgs []string
	var cmdName string

	// Split Shell on whitespace so "env bash" → ["env", "bash"]
	shellParts := strings.Fields(t.Shell)
	if len(shellParts) == 0 {
		return "", "", -1, fmt.Errorf("empty shell")
	}
	shellBin := shellParts[0]
	shellLeadingArgs := shellParts[1:]

	if len(t.Command) > 0 {
		cmdName = t.Command[0]
		cmdArgs = append(cmdArgs, t.Command[1:]...)
		cmdArgs = append(cmdArgs, shellBin)
		cmdArgs = append(cmdArgs, shellLeadingArgs...)
		cmdArgs = append(cmdArgs, t.Args...)
	} else {
		cmdName = shellBin
		cmdArgs = append(cmdArgs, shellLeadingArgs...)
		cmdArgs = append(cmdArgs, t.Args...)
	}

	cmd := exec.CommandContext(ctx, cmdName, cmdArgs...)
	cmd.WaitDelay = time.Second
	cmd.Stdin = strings.NewReader(script)

	env := os.Environ()
	for k, v := range t.Environment {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	for k, v := range t.SensitiveEnvironment {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	cmd.Env = env

	var stdoutBuf, stderrBuf outputBuffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()

	if stdoutBuf.overflow || stderrBuf.overflow {
		return "", "", -1, fmt.Errorf("output too large")
	}
	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()

	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return stdout, stderr, exitErr.ExitCode(), fmt.Errorf("script exited with code %d", exitErr.ExitCode())
		}
		return stdout, stderr, -1, err
	}

	return stdout, stderr, 0, nil
}

func (t *LocalTransport) Close() error { return nil }
func (t *LocalTransport) Kind() string { return "local" }

func (t *LocalTransport) Identity() string { return strings.Join(t.Command, "\x00") }
