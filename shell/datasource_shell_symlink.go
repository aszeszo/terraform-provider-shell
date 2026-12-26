// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ datasource.DataSource              = &shellSymlinkDataSource{}
	_ datasource.DataSourceWithConfigure = &shellSymlinkDataSource{}
)

type shellSymlinkDataSource struct {
	providerData *ProviderData
}

type shellSymlinkDataSourceModel struct {
	ID                  types.String `tfsdk:"id"`
	Path                types.String `tfsdk:"path"`
	ReadCommand         types.String `tfsdk:"read_command"`
	Transport           types.Object `tfsdk:"transport"`
	PrivilegeEscalation types.Object `tfsdk:"privilege_escalation"`
	Exists              types.Bool   `tfsdk:"exists"`
	Target              types.String `tfsdk:"target"`
	TargetExists        types.Bool   `tfsdk:"target_exists"`
	Owner               types.String `tfsdk:"owner"`
	Group               types.String `tfsdk:"group"`
}

func NewShellSymlinkDataSource() datasource.DataSource {
	return &shellSymlinkDataSource{}
}

func (d *shellSymlinkDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_symlink"
}

func (d *shellSymlinkDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		Description: "Reads symbolic link metadata from the target.",
		Attributes: map[string]dschema.Attribute{
			"id": dschema.StringAttribute{
				Computed:    true,
				Description: "SHA256 of path.",
			},
			"path": dschema.StringAttribute{
				Required:    true,
				Description: "Symlink path on target.",
			},
			"read_command": dschema.StringAttribute{
				Sensitive:   true,
				Optional:    true,
				Description: "Override the default read script.",
			},
			"exists": dschema.BoolAttribute{
				Computed:    true,
				Description: "True if the symlink exists.",
			},
			"target": dschema.StringAttribute{
				Computed:    true,
				Description: "Symlink target.",
			},
			"target_exists": dschema.BoolAttribute{
				Computed:    true,
				Description: "True if the symlink target exists.",
			},
			"owner": dschema.StringAttribute{
				Computed:    true,
				Description: "Owner username.",
			},
			"group": dschema.StringAttribute{
				Computed:    true,
				Description: "Group name.",
			},
		},
		Blocks: map[string]dschema.Block{
			"transport": dschema.SingleNestedBlock{
				Description: "Transport configuration.",
				Attributes:  castToDataSourceAttrs(transportSchemaAttributes()),
				Blocks:      castToDataSourceBlocks(transportSchemaBlocks()),
			},
			"privilege_escalation": privilegeEscalationDataSourceBlock(),
		},
	}
}

func (d *shellSymlinkDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	pd, ok := req.ProviderData.(*ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data type", fmt.Sprintf("Expected *ProviderData, got %T", req.ProviderData))
		return
	}
	d.providerData = pd
}

func (d *shellSymlinkDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config shellSymlinkDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	script := DefaultSymlinkReadScript
	if !config.ReadCommand.IsNull() && !config.ReadCommand.IsUnknown() {
		script = config.ReadCommand.ValueString()
	}

	scriptVars := map[string]string{
		"path": config.Path.ValueString(),
	}

	var transportCfg *TransportConfig
	if !config.Transport.IsNull() {
		tc, diags := transportConfigFromObject(ctx, config.Transport)
		resp.Diagnostics.Append(diags...)
		transportCfg = tc
	}
	if resp.Diagnostics.HasError() {
		return
	}

	esc := extractEscalation(ctx, config.PrivilegeEscalation, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	runner := NewCommandRunner(d.providerData)
	result, err := runner.Run(ctx, RunParams{
		Stage:           "read",
		Script:          script,
		ScriptVariables: scriptVars,
		TransportConfig: transportCfg,
		Escalation:      esc,
	})
	if err != nil {
		resp.Diagnostics.AddError("Read failed", err.Error())
		return
	}

	sha := sha256.Sum256([]byte(config.Path.ValueString()))
	config.ID = types.StringValue(fmt.Sprintf("%x", sha))

	if result.Output["exists"] != "true" && result.Output["exists"] != "false" {
		resp.Diagnostics.AddError("Invalid read result", "Expected a boolean exists field.")
		return
	}
	if result.Output["exists"] == "false" {
		config.Exists = types.BoolValue(false)
		config.Target = types.StringValue("")
		config.TargetExists = types.BoolValue(false)
		config.Owner = types.StringValue("")
		config.Group = types.StringValue("")
		resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
		return
	}

	decodeTarget(result, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if result.Output["target"] == "" || (result.Output["target_exists"] != "true" && result.Output["target_exists"] != "false") {
		resp.Diagnostics.AddError("Invalid read result", "Expected target and target_exists.")
		return
	}
	config.Exists = types.BoolValue(true)
	config.TargetExists = types.BoolValue(result.Output["target_exists"] == "true")

	if target, ok := result.Output["target"]; ok {
		config.Target = types.StringValue(target)
	}
	if owner, ok := result.Output["owner"]; ok {
		config.Owner = types.StringValue(owner)
	}
	if group, ok := result.Output["group"]; ok {
		config.Group = types.StringValue(group)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}
