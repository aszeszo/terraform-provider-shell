// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Validate again before execution, including deletes from older state and
// paths or owners that were unknown during configuration validation.
func runFilesystem(ctx context.Context, pd *ProviderData, private targetState, transport, escalation, commands types.Object, fallback, stage string, vars map[string]string, diags *diag.Diagnostics) *RunResult {
	for _, key := range []string{"path", "filename"} {
		if name, ok := vars[key]; ok && !safePath(name) {
			diags.AddError("Unsafe managed path", "Check the path on the original target before reconciling state.")
			return nil
		}
	}
	for _, key := range []string{"owner", "group"} {
		if v := vars[key]; v != "" && !validOwner(v) {
			diags.AddError("Invalid ownership", "Supply an individual user or group name or numeric ID.")
			return nil
		}
	}
	for _, key := range []string{"file_permission", "directory_permission"} {
		if mode := vars[key]; mode != "" && !validMode(mode, diags) {
			return nil
		}
	}

	script := fallback
	if !commands.IsNull() {
		override, ok := commands.Attributes()[stage].(types.String)
		if !ok || override.IsUnknown() {
			diags.AddError("Invalid script override", "Resolve the command before execution.")
			return nil
		}
		if !override.IsNull() {
			script = override.ValueString()
		}
	}
	tc, d := transportConfigFromObject(ctx, transport)
	diags.Append(d...)
	esc := extractEscalation(ctx, escalation, diags)
	if diags.HasError() {
		return nil
	}
	res, err := NewCommandRunner(pd).Run(ctx, RunParams{
		Stage: stage, Script: script, ScriptVariables: vars,
		TransportConfig: tc, Escalation: esc, Private: private,
		FilePayload: script == DefaultFileScript,
	})
	if err != nil {
		diags.AddError("Filesystem "+stage+" failed", err.Error())
		return nil
	}
	return res
}

func validOwner(value string) bool {
	return !strings.HasPrefix(value, "-") && !strings.ContainsAny(value, ":\x00") && strings.TrimSpace(value) != ""
}
