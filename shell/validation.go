// SPDX-License-Identifier: MPL-2.0
package shell

import (
	"context"
	"encoding/base64"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

var shaPattern = regexp.MustCompile("^[0-9a-f]{64}$")

func validMode(value string, d *diag.Diagnostics) bool {
	if err := ValidateFileMode(value); err != nil {
		d.AddError("Invalid permission", "Expected three or four octal digits.")
		return false
	}
	return true
}

// stat can return a single digit for a mode such as 0000.
func validObservedMode(perm string, d *diag.Diagnostics) bool {
	if len(perm) > 0 && len(perm) < 3 {
		perm = normalizeFileMode(perm)
	}
	return validMode(perm, d)
}

func refreshedMode(prior types.String, observed string) types.String {
	if !prior.IsNull() && normalizeFileMode(prior.ValueString()) == normalizeFileMode(observed) {
		return prior
	}
	return types.StringValue(normalizeFileMode(observed))
}

func interpreterArgs(ctx context.Context, v types.List, d *diag.Diagnostics) []string {
	argv := []string{}
	if !v.IsNull() {
		d.Append(v.ElementsAs(ctx, &argv, false)...)
		if len(argv) == 0 {
			d.AddError("Invalid interpreter", "Provide a shell executable.")
		}
		if err := validateInterpreter(argv); err != nil {
			d.AddError("Invalid interpreter", err.Error())
		}
	}
	return argv
}

func safePath(p string) bool {
	if strings.TrimSpace(p) == "" || strings.ContainsRune(p, 0) || strings.HasPrefix(p, "-") || strings.HasSuffix(p, "/") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return false
		}
	}
	return p != "." && !strings.HasSuffix(p, "/.")
}

func importPath(ctx context.Context, key string, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if !safePath(req.ID) {
		resp.Diagnostics.AddError("Invalid import path", "Provide a safe filesystem path on the provider target.")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root(key), req, resp)
}
func (r *shellDirectoryResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPath(ctx, "path", req, resp)
}
func (r *shellSymlinkResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPath(ctx, "path", req, resp)
}

func decodeTarget(result *RunResult, d *diag.Diagnostics) {
	if encoded, ok := result.Output["target_base64"]; ok {
		b, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || !utf8.Valid(b) || len(b) < 2 || b[len(b)-1] != '\n' {
			d.AddError("Invalid link target", "Expected a UTF-8 symlink target.")
			return
		}
		result.Output["target"] = string(b[:len(b)-1])
	}
}

// Validate shared options when known. Expressions that depend on other
// resources are resolved again before execution.
func validateConfig(ctx context.Context, c tfsdk.Config, d *diag.Diagnostics) {
	var fields map[string]tftypes.Value
	if err := c.Raw.As(&fields); err != nil {
		d.AddError("Invalid configuration", "Cannot decode configuration.")
		return
	}
	known := func(k string) bool { v, ok := fields[k]; return ok && v.IsFullyKnown() && !v.IsNull() }
	get := func(k string, target any) { d.Append(c.GetAttribute(ctx, path.Root(k), target)...) }
	if known("transport") {
		var obj types.Object
		get("transport", &obj)
		_, diags := transportConfigFromObject(ctx, obj)
		d.Append(diags...)
	}
	if known("privilege_escalation") {
		var obj types.Object
		get("privilege_escalation", &obj)
		extractEscalation(ctx, obj, d)
	}
	if known("interpreter") {
		var list types.List
		get("interpreter", &list)
		interpreterArgs(ctx, list, d)
	}
	if known("timeout") {
		var v types.String
		get("timeout", &v)
		if dur, err := time.ParseDuration(v.ValueString()); err != nil || dur <= 0 {
			d.AddError("Invalid timeout", "Specify a positive duration such as 30s.")
		}
	}
	for _, k := range []string{"environment", "sensitive_environment", "script_variables", "sensitive_script_variables"} {
		if !known(k) {
			continue
		}
		var m map[string]string
		get(k, &m)
		var err error
		if strings.HasSuffix(k, "environment") {
			err = validateNames(m, nil, nil, nil)
		} else {
			err = validateNames(nil, nil, m, nil)
		}
		if err != nil {
			d.AddAttributeError(path.Root(k), "Invalid variable", err.Error())
		}
	}
	for _, k := range []string{"owner", "group", "filename", "path", "target", "file_permission", "directory_permission", "working_directory"} {
		if !known(k) {
			continue
		}
		var v types.String
		get(k, &v)
		value := v.ValueString()
		switch k {
		case "owner", "group":
			if !validOwner(value) {
				d.AddAttributeError(path.Root(k), "Invalid ownership", "Supply an individual user or group name or numeric ID.")
			}
		case "path", "filename":
			_, managed := fields["commands"]
			if managed && !safePath(value) {
				d.AddAttributeError(path.Root(k), "Unsafe path", "Avoid empty paths, root, parent traversal, trailing slash and leading dash.")
			}
		case "target", "working_directory":
			if value == "" || strings.ContainsRune(value, 0) {
				d.AddAttributeError(path.Root(k), "Invalid value", "Supply a nonempty path.")
			}
		default:
			validMode(value, d)
		}
	}
	if _, ok := fields["triggers"]; ok && fields["commands"].IsNull() {
		d.AddError("Missing commands", "Provide a commands block with create and delete.")
	}
	if known("commands") {
		var cmds lifecycleCommandsModel
		get("commands", &cmds)
		for _, command := range []types.String{cmds.Create, cmds.Read, cmds.Update, cmds.Delete} {
			if !command.IsNull() && strings.TrimSpace(command.ValueString()) == "" {
				d.AddError("Empty command", "Supply a script or omit the optional command.")
			}
		}
	}
	if _, ok := fields["content_wo"]; ok {
		count := 0
		for _, k := range []string{"content", "content_base64", "source", "content_wo"} {
			if !fields[k].IsKnown() {
				return
			}
			if known(k) {
				count++
			}
		}
		if count != 1 {
			d.AddError("Invalid file content", "Provide exactly one of content, content_base64, source or content_wo.")
		}
		if !fields["content_wo_version"].IsKnown() {
			return
		}
		if known("content_wo") != known("content_wo_version") {
			d.AddError("Invalid write-only content", "Supply content_wo and content_wo_version together.")
		}
		if known("content_wo_version") {
			if known("file_permission") {
				var mode types.String
				get("file_permission", &mode)
				if !strings.HasSuffix(mode.ValueString(), "00") {
					d.AddError("Unsafe write-only permissions", "Set file_permission to an owner-only mode such as 0600.")
				}
			}
			var v types.Int64
			get("content_wo_version", &v)
			if v.ValueInt64() < 1 {
				d.AddError("Invalid rotation version", "Specify a positive content_wo_version.")
			}
		}
	}
}

func (*shellProvider) ValidateConfig(ctx context.Context, req provider.ValidateConfigRequest, resp *provider.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
}
func (*shellScriptResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
}
func (r *shellFileResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
	if !r.sensitive {
		var version types.Int64
		var mode types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("content_wo_version"), &version)...)
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("file_permission"), &mode)...)
		if !version.IsNull() && !version.IsUnknown() && mode.IsNull() {
			resp.Diagnostics.AddError("Unsafe write-only permissions", "Explicitly set file_permission to 0600 or use shell_sensitive_file.")
		}
	}
}
func (*shellDirectoryResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
}
func (*shellSymlinkResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
}
func (*shellScriptDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
}
func (*shellFileDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
}
func (*shellDirectoryDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
}
func (*shellSymlinkDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	validateConfig(ctx, req.Config, &resp.Diagnostics)
}
