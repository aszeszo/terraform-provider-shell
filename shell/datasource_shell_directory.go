// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ datasource.DataSource              = &shellDirectoryDataSource{}
	_ datasource.DataSourceWithConfigure = &shellDirectoryDataSource{}
)

type shellDirectoryDataSource struct {
	providerData *ProviderData
}

type shellDirectoryDataSourceModel struct {
	ID                  types.String `tfsdk:"id"`
	Path                types.String `tfsdk:"path"`
	ReadCommand         types.String `tfsdk:"read_command"`
	ListEntries         types.Bool   `tfsdk:"list_entries"`
	Transport           types.Object `tfsdk:"transport"`
	PrivilegeEscalation types.Object `tfsdk:"privilege_escalation"`
	Exists              types.Bool   `tfsdk:"exists"`
	DirectoryPermission types.String `tfsdk:"directory_permission"`
	Owner               types.String `tfsdk:"owner"`
	Group               types.String `tfsdk:"group"`
	Entries             types.List   `tfsdk:"entries"`
}

func NewShellDirectoryDataSource() datasource.DataSource {
	return &shellDirectoryDataSource{}
}

func (d *shellDirectoryDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_directory"
}

func (d *shellDirectoryDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		Description: "Reads directory metadata from the target.",
		Attributes: map[string]dschema.Attribute{
			"id": dschema.StringAttribute{
				Computed:    true,
				Description: "SHA256 of path.",
			},
			"path": dschema.StringAttribute{
				Required:    true,
				Description: "Directory path on target.",
			},
			"read_command": dschema.StringAttribute{
				Sensitive:   true,
				Optional:    true,
				Description: "Override the default read script.",
			},
			"list_entries": dschema.BoolAttribute{
				Optional:    true,
				Description: "If true, populate entries with direct children.",
			},
			"exists": dschema.BoolAttribute{
				Computed:    true,
				Description: "True if the directory exists.",
			},
			"directory_permission": dschema.StringAttribute{
				Computed:    true,
				Description: "Octal permission.",
			},
			"owner": dschema.StringAttribute{
				Computed:    true,
				Description: "Owner username.",
			},
			"group": dschema.StringAttribute{
				Computed:    true,
				Description: "Group name.",
			},
			"entries": dschema.ListAttribute{
				Computed:    true,
				Description: "Direct children (non-recursive).",
				ElementType: types.StringType,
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

func (d *shellDirectoryDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *shellDirectoryDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config shellDirectoryDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	script := DefaultDirectoryReadScript
	if !config.ReadCommand.IsNull() && !config.ReadCommand.IsUnknown() {
		script = config.ReadCommand.ValueString()
	}

	listEntries := "false"
	if !config.ListEntries.IsNull() && config.ListEntries.ValueBool() {
		listEntries = "true"
	}

	scriptVars := map[string]string{
		"path":         config.Path.ValueString(),
		"list_entries": listEntries,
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
		config.DirectoryPermission = types.StringValue("")
		config.Owner = types.StringValue("")
		config.Group = types.StringValue("")
		entries, _ := types.ListValueFrom(ctx, types.StringType, []string{})
		config.Entries = entries
		resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
		return
	}

	config.Exists = types.BoolValue(true)

	if perm, ok := result.Output["permission"]; ok {
		if !validObservedMode(perm, &resp.Diagnostics) {
			return
		}
		config.DirectoryPermission = types.StringValue(normalizeFileMode(perm))
	}
	if owner, ok := result.Output["owner"]; ok {
		config.Owner = types.StringValue(owner)
	}
	if group, ok := result.Output["group"]; ok {
		config.Group = types.StringValue(group)
	}

	entryList := []string{}
	if config.ListEntries.ValueBool() {
		entriesJSON, encoded := result.Output["entries_base64"]
		if !encoded {
			entriesJSON = result.Output["entries"]
		}
		if err := json.Unmarshal([]byte(entriesJSON), &entryList); err != nil || entryList == nil {
			resp.Diagnostics.AddError("Invalid entries", "Expected an array of names.")
			return
		}
		if encoded {
			for i, item := range entryList {
				b, err := base64.StdEncoding.DecodeString(item)
				if err != nil || !utf8.Valid(b) {
					resp.Diagnostics.AddError("Invalid name", "Expected a UTF-8 filename.")
					return
				}
				entryList[i] = string(b)
			}
			sort.Strings(entryList)
		}
	}
	entries, diags := types.ListValueFrom(ctx, types.StringType, entryList)
	resp.Diagnostics.Append(diags...)
	config.Entries = entries

	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}
