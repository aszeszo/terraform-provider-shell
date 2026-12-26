// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// CommandRunner composes preamble + script and runs via transport.
type CommandRunner struct {
	providerData *ProviderData
}

func NewCommandRunner(pd *ProviderData) *CommandRunner {
	return &CommandRunner{providerData: pd}
}

// RunParams holds parameters for a script execution.
type RunParams struct {
	FilePayload         bool
	Private             targetState
	WorkingDirectory    string
	Interpreter         []string
	Stage               string // create, read, update, delete
	Script              string
	ScriptVariables     map[string]string
	SensitiveScriptVars map[string]string
	Environment         map[string]string
	SensitiveEnv        map[string]string
	PreviousOutputJSON  string
	TransportConfig     *TransportConfig
	Escalation          *PrivilegeEscalationConfig
}

// RunResult holds the result of a script execution.
type RunResult struct {
	Output          map[string]string
	SensitiveOutput map[string]string
}

// Run executes a script with the given parameters.
func (r *CommandRunner) Run(ctx context.Context, params RunParams) (*RunResult, error) {
	started := time.Now()
	timeout := 5 * time.Minute
	if params.Stage == "create" || params.Stage == "update" {
		timeout = 10 * time.Minute
	}
	if r.providerData != nil && r.providerData.Timeout > 0 {
		timeout = r.providerData.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if r.providerData != nil && r.providerData.Gate != nil {
		select {
		case r.providerData.Gate <- struct{}{}:
			defer func() { <-r.providerData.Gate }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	// Merge environments: provider defaults + resource-level
	env := make(map[string]string)
	if r.providerData != nil {
		for k, v := range r.providerData.Environment {
			env[k] = v
		}
	}
	for k, v := range params.Environment {
		env[k] = v
	}

	sensitiveEnv := make(map[string]string)
	if r.providerData != nil {
		for k, v := range r.providerData.SensitiveEnvironment {
			sensitiveEnv[k] = v
		}
	}
	for k, v := range params.SensitiveEnv {
		sensitiveEnv[k] = v
	}

	if err := validateNames(env, sensitiveEnv, params.ScriptVariables, params.SensitiveScriptVars); err != nil {
		return nil, err
	}
	// Do not export the built-in file payload to child processes (ARG_MAX).
	payload := ""
	if params.FilePayload && params.Stage != "read" && params.Stage != "delete" {
		payload = "unset SHELL_VAR_content_base64\nSHELL_VAR_content_base64=" + shellQuote(params.ScriptVariables["content_base64"]) + "\n"
		params.ScriptVariables = maps.Clone(params.ScriptVariables)
		delete(params.ScriptVariables, "content_base64")
	}
	preamble := buildPreamble(params.Stage, params.ScriptVariables, params.SensitiveScriptVars, env, sensitiveEnv, params.PreviousOutputJSON)
	if dir := params.WorkingDirectory; dir != "" {
		if strings.HasPrefix(dir, "-") {
			dir = "./" + dir
		}
		preamble += "CDPATH='' cd " + shellQuote(dir) + " || exit 1\n"
	}
	fullScript := wrapWithPrivilegeEscalation(preamble+payload+params.Script, params.Escalation)
	cfg := params.TransportConfig
	if cfg == nil && r.providerData != nil {
		cfg = r.providerData.Transport
	}
	if cfg == nil && params.Interpreter != nil {
		argv := params.Interpreter
		if len(argv) == 0 && r.providerData != nil {
			argv = r.providerData.Interpreter
		}
		if len(argv) > 0 {
			cfg = &TransportConfig{Type: "local", Local: &LocalTransportConfig{Shell: argv[0], Args: argv[1:]}}
		}
	}
	var transport Transport
	var err error
	if params.TransportConfig == nil && r.providerData != nil && r.providerData.openTarget != nil {
		transport, err = r.providerData.openTarget(ctx)
	} else {
		transport, err = NewTransport(ctx, cfg)
	}
	if err != nil {
		return nil, fmt.Errorf("transport setup failed: %w", err)
	}
	defer transport.Close()
	if params.Private != nil {
		if err := checkTarget(ctx, params.Private, transport); err != nil {
			return nil, err
		}
	}
	stdout, _, code, err := transport.Execute(ctx, fullScript)
	tflog.Debug(ctx, "script completed", map[string]any{"stage": params.Stage, "transport": transport.Kind(), "exit_code": code, "elapsed": time.Since(started).String()})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || code != 0 {
		if code < 0 {
			return nil, fmt.Errorf("%s %s failed during execution or output exceeded %d bytes", transport.Kind(), params.Stage, maxOutput)
		}
		return nil, fmt.Errorf("%s %s exited with code %d (output withheld)", transport.Kind(), params.Stage, code)
	}
	if params.Stage == "delete" {
		return &RunResult{}, nil
	}
	out, private, err := parseOutput(stdout)
	if err != nil {
		return nil, err
	}
	return &RunResult{Output: out, SensitiveOutput: private}, nil
}

// The framework exposes private state through the response for each operation.
type targetState interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
	SetKey(context.Context, string, []byte) diag.Diagnostics
}

func checkTarget(ctx context.Context, state targetState, t Transport) error {
	prev, d := state.GetKey(ctx, "target")
	if d.HasError() {
		return fmt.Errorf("cannot read stored target identity")
	}
	identity, _ := json.Marshal(fmt.Sprintf("%x", sha256.Sum256([]byte(t.Kind()+"\x00"+t.Identity()))))
	if len(prev) > 0 && !bytes.Equal(prev, identity) {
		return fmt.Errorf("target identity changed. Restore the original target or reconcile state explicitly before migrating")
	}
	if len(prev) == 0 && state.SetKey(ctx, "target", identity).HasError() {
		return fmt.Errorf("cannot store target identity")
	}
	return nil
}

var variableName = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_]*$")

func validateNames(env, secretEnv, vars, secretVars map[string]string) error {
	for i, m := range []map[string]string{env, secretEnv, vars, secretVars} {
		for k, v := range m {
			if !variableName.MatchString(k) || (i < 2 && (k == "SHELL_ACTION" || k == "PREVIOUS_OUTPUT_JSON" || strings.HasPrefix(k, "SHELL_VAR_"))) {
				return fmt.Errorf("invalid or reserved environment or script variable name")
			}
			if strings.ContainsRune(v, 0) {
				return fmt.Errorf("environment and script values cannot contain NUL")
			}
		}
	}
	return nil
}

func buildPreamble(stage string, vars, sensitiveVars, env, sensitiveEnv map[string]string, previousOutputJSON string) string {
	var b strings.Builder

	b.WriteString("#!/usr/bin/env sh\n")
	b.WriteString("# ---- provider-injected preamble (not written to disk) ----\n")
	fmt.Fprintf(&b, "export SHELL_ACTION=%s\n", shellQuote(stage))

	// Script variables (SHELL_VAR_ prefix)
	keys := sortedKeys(vars)
	for _, k := range keys {
		fmt.Fprintf(&b, "export SHELL_VAR_%s=%s\n", k, shellQuote(vars[k]))
	}
	keys = sortedKeys(sensitiveVars)
	for _, k := range keys {
		fmt.Fprintf(&b, "export SHELL_VAR_%s=%s\n", k, shellQuote(sensitiveVars[k]))
	}

	// Environment variables (user's key verbatim)
	keys = sortedKeys(env)
	for _, k := range keys {
		fmt.Fprintf(&b, "export %s=%s\n", k, shellQuote(env[k]))
	}
	keys = sortedKeys(sensitiveEnv)
	for _, k := range keys {
		fmt.Fprintf(&b, "export %s=%s\n", k, shellQuote(sensitiveEnv[k]))
	}

	// Previous output JSON via heredoc
	if previousOutputJSON == "" {
		b.WriteString("export PREVIOUS_OUTPUT_JSON=''\n")
	} else {
		b.WriteString("__PREV_STATE=$(cat <<'__TFSHELL_EOF__'\n")
		b.WriteString(previousOutputJSON)
		b.WriteString("\n__TFSHELL_EOF__\n)\n")
		b.WriteString("export PREVIOUS_OUTPUT_JSON=\"$__PREV_STATE\"\n")
		b.WriteString("unset __PREV_STATE\n")
	}

	b.WriteString("set -- \"$SHELL_ACTION\"\n")
	b.WriteString("# ---- end preamble ----\n")

	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ComputeChecksum returns SHA256 hex of combined maps for drift detection.
func ComputeChecksum(maps ...map[string]string) string {
	merged := make(map[string]string)
	for _, m := range maps {
		for k, v := range m {
			merged[k] = v
		}
	}
	data, _ := json.Marshal(merged)
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

// ComputeCommandsChecksum returns SHA256 hex of commands for drift detection.
func ComputeCommandsChecksum(create, read, update, del string) string {
	data := map[string]string{
		"create": create,
		"read":   read,
		"update": update,
		"delete": del,
	}
	j, _ := json.Marshal(data)
	sum := sha256.Sum256(j)
	return fmt.Sprintf("%x", sum)
}
