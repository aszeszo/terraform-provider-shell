// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ datasource.DataSource              = &shellFileDataSource{}
	_ datasource.DataSourceWithConfigure = &shellFileDataSource{}
)

type shellFileDataSource struct {
	providerData *ProviderData
	sensitive    bool
}

type shellFileDataSourceModel struct {
	ID                  types.String `tfsdk:"id"`
	Filename            types.String `tfsdk:"filename"`
	ReadCommand         types.String `tfsdk:"read_command"`
	Transport           types.Object `tfsdk:"transport"`
	PrivilegeEscalation types.Object `tfsdk:"privilege_escalation"`
	Content             types.String `tfsdk:"content"`
	ContentBase64       types.String `tfsdk:"content_base64"`
	ContentSHA256       types.String `tfsdk:"content_sha256"`
	ContentMD5          types.String `tfsdk:"content_md5"`
	FilePermission      types.String `tfsdk:"file_permission"`
	Owner               types.String `tfsdk:"owner"`
	Group               types.String `tfsdk:"group"`
	Exists              types.Bool   `tfsdk:"exists"`
}

func NewShellSensitiveFileDataSource() datasource.DataSource {
	return &shellFileDataSource{sensitive: true}
}
func NewShellFileDataSource() datasource.DataSource {
	return &shellFileDataSource{}
}

func (d *shellFileDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_file"
	if d.sensitive {
		resp.TypeName = req.ProviderTypeName + "_sensitive_file"
	}
}

func (d *shellFileDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		Description: "Reads a regular file. Both content and base64 are stored in state, including for sensitive files.",
		Attributes: map[string]dschema.Attribute{
			"id": dschema.StringAttribute{
				Computed:    true,
				Description: "SHA256 of path.",
			},
			"filename": dschema.StringAttribute{
				Required:    true,
				Description: "Target path.",
			},
			"read_command": dschema.StringAttribute{
				Sensitive:   true,
				Optional:    true,
				Description: "Override the default read script.",
			},
			"content": dschema.StringAttribute{Sensitive: d.sensitive,
				Computed:    true,
				Description: "UTF-8 content, null for invalid UTF-8. Use content_base64 for binary data.",
			},
			"content_base64": dschema.StringAttribute{Sensitive: d.sensitive,
				Computed:    true,
				Description: "Base64-encoded content.",
			},
			"content_sha256": dschema.StringAttribute{Sensitive: d.sensitive,
				Computed:    true,
				Description: "Hex SHA256.",
			},
			"content_md5": dschema.StringAttribute{Sensitive: d.sensitive,
				Computed:    true,
				Description: "Hex MD5.",
			},
			"file_permission": dschema.StringAttribute{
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
			"exists": dschema.BoolAttribute{
				Computed:    true,
				Description: "True if the file exists.",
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

func (d *shellFileDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *shellFileDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config shellFileDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	script := DefaultFileReadScript
	if d.sensitive {
		script = DefaultSensitiveFileReadScript
	}
	if !config.ReadCommand.IsNull() && !config.ReadCommand.IsUnknown() {
		script = config.ReadCommand.ValueString()
	}

	scriptVars := map[string]string{
		"filename": config.Filename.ValueString(),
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

	if result.Output["exists"] != "true" && result.Output["exists"] != "false" {
		resp.Diagnostics.AddError("Invalid read result", "Expected a boolean exists field.")
		return
	}
	if result.Output["exists"] == "false" {
		config.Exists = types.BoolValue(false)
		config.Content = types.StringValue("")
		config.ContentBase64 = types.StringValue("")
		config.ContentSHA256 = types.StringValue("")
		config.ContentMD5 = types.StringValue("")
		config.FilePermission = types.StringValue("")
		config.Owner = types.StringValue("")
		config.Group = types.StringValue("")
		config.ID = types.StringValue("")
		resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
		return
	}

	config.Exists = types.BoolValue(true)

	contentB64, ok := result.Output["content_base64"]
	if d.sensitive {
		contentB64, ok = result.SensitiveOutput["content_base64"]
	}
	if !ok {
		resp.Diagnostics.AddError("Missing file content", "Expected content_base64 in the read response.")
		return
	}
	config.ContentBase64 = types.StringValue(contentB64)

	contentBytes, err := base64.StdEncoding.DecodeString(contentB64)
	if err != nil {
		resp.Diagnostics.AddError("Invalid content", "Expected valid base64.")
		return
	} else if len(contentBytes) > maxFileSize {
		resp.Diagnostics.AddError("File too large", "File exceeds the 8 MiB limit.")
		return
	} else if !utf8.Valid(contentBytes) {
		config.Content = types.StringNull()
	} else {
		config.Content = types.StringValue(string(contentBytes))
	}

	sha := sha256.Sum256(contentBytes)
	md := md5.Sum(contentBytes)
	config.ContentSHA256 = types.StringValue(fmt.Sprintf("%x", sha))
	config.ContentMD5 = types.StringValue(fmt.Sprintf("%x", md))
	config.ID = pathID(config.Filename.ValueString())

	if perm, ok := result.Output["permission"]; ok {
		if !validObservedMode(perm, &resp.Diagnostics) {
			return
		}
		config.FilePermission = types.StringValue(normalizeFileMode(perm))
	}
	if owner, ok := result.Output["owner"]; ok {
		config.Owner = types.StringValue(owner)
	}
	if group, ok := result.Output["group"]; ok {
		config.Group = types.StringValue(group)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}
