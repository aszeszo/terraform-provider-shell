// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ datasource.DataSource              = &shellScriptDataSource{}
	_ datasource.DataSourceWithConfigure = &shellScriptDataSource{}
)

type shellScriptDataSource struct {
	providerData *ProviderData
}

type shellScriptDataSourceModel struct {
	ID                       types.String `tfsdk:"id"`
	Script                   types.String `tfsdk:"script"`
	ScriptVariables          types.Map    `tfsdk:"script_variables"`
	SensitiveScriptVariables types.Map    `tfsdk:"sensitive_script_variables"`
	Environment              types.Map    `tfsdk:"environment"`
	SensitiveEnvironment     types.Map    `tfsdk:"sensitive_environment"`
	Interpreter              types.List   `tfsdk:"interpreter"`
	WorkingDirectory         types.String `tfsdk:"working_directory"`
	Transport                types.Object `tfsdk:"transport"`
	PrivilegeEscalation      types.Object `tfsdk:"privilege_escalation"`
	Output                   types.Map    `tfsdk:"output"`
	SensitiveOutput          types.Map    `tfsdk:"sensitive_output"`
}

func NewShellScriptDataSource() datasource.DataSource {
	return &shellScriptDataSource{}
}

func (d *shellScriptDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_script"
}

func (d *shellScriptDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		Description: "Runs a read-only shell script and captures its JSON output.",
		Attributes: map[string]dschema.Attribute{
			"id": dschema.StringAttribute{
				Computed:    true,
				Description: "Data source identifier.",
			},
			"script": dschema.StringAttribute{
				Required:    true,
				Description: "Script body to execute.",
				Sensitive:   true,
			},
			"script_variables": dschema.MapAttribute{
				Optional:    true,
				Description: "Variables passed as SHELL_VAR_<name>.",
				ElementType: types.StringType,
			},
			"sensitive_script_variables": dschema.MapAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Sensitive script variables.",
				ElementType: types.StringType,
			},
			"environment": dschema.MapAttribute{
				Optional:    true,
				Description: "Environment variables.",
				ElementType: types.StringType,
			},
			"sensitive_environment": dschema.MapAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Sensitive environment variables.",
				ElementType: types.StringType,
			},
			"interpreter": dschema.ListAttribute{
				Optional:    true,
				Description: "Interpreter command (ignored when transport is set).",
				ElementType: types.StringType,
			},
			"working_directory": dschema.StringAttribute{
				Optional:    true,
				Description: "Working directory.",
			},
			"output": dschema.MapAttribute{
				Computed:    true,
				Description: "Non-sensitive output.",
				ElementType: types.StringType,
			},
			"sensitive_output": dschema.MapAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Sensitive output.",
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

func (d *shellScriptDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *shellScriptDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config shellScriptDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scriptVars := make(map[string]string)
	if !config.ScriptVariables.IsNull() && !config.ScriptVariables.IsUnknown() {
		resp.Diagnostics.Append(config.ScriptVariables.ElementsAs(ctx, &scriptVars, false)...)
	}

	sensitiveVars := make(map[string]string)
	if !config.SensitiveScriptVariables.IsNull() && !config.SensitiveScriptVariables.IsUnknown() {
		resp.Diagnostics.Append(config.SensitiveScriptVariables.ElementsAs(ctx, &sensitiveVars, false)...)
	}

	env := make(map[string]string)
	if !config.Environment.IsNull() && !config.Environment.IsUnknown() {
		resp.Diagnostics.Append(config.Environment.ElementsAs(ctx, &env, false)...)
	}

	sensitiveEnv := make(map[string]string)
	if !config.SensitiveEnvironment.IsNull() && !config.SensitiveEnvironment.IsUnknown() {
		resp.Diagnostics.Append(config.SensitiveEnvironment.ElementsAs(ctx, &sensitiveEnv, false)...)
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

	argv := interpreterArgs(ctx, config.Interpreter, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	runner := NewCommandRunner(d.providerData)
	result, err := runner.Run(ctx, RunParams{Interpreter: argv, WorkingDirectory: config.WorkingDirectory.ValueString(),
		Stage:               "read",
		Script:              config.Script.ValueString(),
		ScriptVariables:     scriptVars,
		SensitiveScriptVars: sensitiveVars,
		Environment:         env,
		SensitiveEnv:        sensitiveEnv,
		TransportConfig:     transportCfg,
		Escalation:          esc,
	})

	if err != nil {
		resp.Diagnostics.AddError("Script failed", err.Error())
		return
	}

	if len(result.Output)+len(result.SensitiveOutput) == 0 {
		resp.Diagnostics.AddError("Missing script output", "Print a nonempty JSON object.")
		return
	}
	config.ID = types.StringValue(ComputeChecksum(result.Output))

	outputMap, diags := types.MapValueFrom(ctx, types.StringType, result.Output)
	resp.Diagnostics.Append(diags...)
	config.Output = outputMap

	sensitiveMap, diags := types.MapValueFrom(ctx, types.StringType, result.SensitiveOutput)
	resp.Diagnostics.Append(diags...)
	config.SensitiveOutput = sensitiveMap

	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}

// castToDataSourceAttrs converts provider schema attributes to datasource schema attributes.
func castToDataSourceAttrs(providerAttrs map[string]schema.Attribute) map[string]dschema.Attribute {
	result := make(map[string]dschema.Attribute)
	for k, attr := range providerAttrs {
		switch a := attr.(type) {
		case schema.StringAttribute:
			result[k] = dschema.StringAttribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
				Validators:  a.Validators,
			}
		case schema.BoolAttribute:
			result[k] = dschema.BoolAttribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
			}
		case schema.Int64Attribute:
			result[k] = dschema.Int64Attribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
			}
		case schema.ListAttribute:
			result[k] = dschema.ListAttribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
				ElementType: a.ElementType,
			}
		case schema.MapAttribute:
			result[k] = dschema.MapAttribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
				ElementType: a.ElementType,
			}
		}
	}
	return result
}

// castToDataSourceBlocks converts provider schema blocks to datasource schema blocks.
func castToDataSourceBlocks(providerBlocks map[string]schema.Block) map[string]dschema.Block {
	result := make(map[string]dschema.Block)
	for k, block := range providerBlocks {
		switch b := block.(type) {
		case schema.SingleNestedBlock:
			result[k] = dschema.SingleNestedBlock{
				Description: b.Description,
				Attributes:  castToDataSourceAttrs(b.Attributes),
			}
		}
	}
	return result
}
